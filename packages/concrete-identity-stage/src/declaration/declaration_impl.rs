//! Static finality classification, member declaration assembly, and settings-bounded plan admission for [`super`].

use std::collections::BTreeMap;

use identity_stage_port::declaration::{
    CompensableRefusalProfile, IdentityCustodyCapability, IdentityDeviceRole,
    IdentitySigningOrigin, IdentityStageCrashRepetitionBehavior, IdentityStageCrossSlotRelation,
    IdentityStageFinalityDeclaration, IdentityStageInnerFamilySelection,
    IdentityStageIrreversibleEffectDeclaration, IdentityStageMemberDeclaration,
    IdentityStageMemberDeclarationConstructorParams, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStageSideEffectDeclaration, IdentitySubmissionMode,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    ACCOUNT_LIFECYCLE_ACCEPTED_HANDSHAKE_FORMS, ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_POP_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_PUBLIC_KEY_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_WRAP_COINS_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_POP_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_PUBLIC_KEY_FORMS, ACCOUNT_LIFECYCLE_IDENTIFIER,
    AccountLifecycleAdmittedPlan, AccountLifecycleDeclarationError,
    AccountLifecycleMemberDeclarationReturn, AccountLifecyclePlanAdmissionParams,
    AccountLifecyclePlanAdmissionReturn,
};

/// Returns the static side-effect and finality declaration for one closed `IdentityStageOperationKind`.
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-04, IW-01, BRANCH-SIDE-EFFECT-UPGRADE-CUSTODY-COMPENSABLE, BRANCH-SIDE-EFFECT-RESUMABLE-OPERATIONS
/// // Contract: UpgradeCustodyInPlace is Compensable(RefusesAfterOwnEffect) while BindIdentity is Resumable, both DeduplicatedByServiceIdentity.
/// // Arrange: IdentityStageOperationKind::UpgradeCustodyInPlace and IdentityStageOperationKind::BindIdentity.
/// // Act: invoke account_lifecycle_side_effect_for_operation on both variants.
/// // Assert: UpgradeCustodyInPlace allows post-own-effect refusal while BindIdentity is Resumable without post-own-effect refusal.
/// use concrete_identity_stage::declaration::account_lifecycle_side_effect_for_operation;
/// use identity_stage_port::declaration::{
///     CompensableRefusalProfile, IdentityStageCrashRepetitionBehavior,
///     IdentityStageFinalityDeclaration, IdentityStageIrreversibleEffectDeclaration,
///     IdentityStageOperationKind, IdentityStageSideEffectDeclaration,
/// };
///
/// // Arrange
/// let upgrade = IdentityStageOperationKind::UpgradeCustodyInPlace;
/// let bind = IdentityStageOperationKind::BindIdentity;
///
/// // Act
/// let upgrade_decl = account_lifecycle_side_effect_for_operation(upgrade);
/// let bind_decl = account_lifecycle_side_effect_for_operation(bind);
///
/// // Assert
/// assert_eq!(
///     upgrade_decl,
///     IdentityStageSideEffectDeclaration::Irreversible(
///         IdentityStageIrreversibleEffectDeclaration {
///             finality: IdentityStageFinalityDeclaration::Compensable(
///                 CompensableRefusalProfile::RefusesAfterOwnEffect,
///             ),
///             crash_repetition:
///                 IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
///         }
///     )
/// );
/// assert_eq!(
///     bind_decl,
///     IdentityStageSideEffectDeclaration::Irreversible(
///         IdentityStageIrreversibleEffectDeclaration {
///             finality: IdentityStageFinalityDeclaration::Resumable {
///                 can_refuse_after_admission: true,
///             },
///             crash_repetition:
///                 IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
///         }
///     )
/// );
/// ```
#[must_use]
pub const fn account_lifecycle_side_effect_for_operation(
    operation: IdentityStageOperationKind,
) -> IdentityStageSideEffectDeclaration {
    match operation {
        IdentityStageOperationKind::UpgradeCustodyInPlace => {
            IdentityStageSideEffectDeclaration::Irreversible(
                IdentityStageIrreversibleEffectDeclaration {
                    finality: IdentityStageFinalityDeclaration::Compensable(
                        CompensableRefusalProfile::RefusesAfterOwnEffect,
                    ),
                    crash_repetition:
                        IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
                },
            )
        }
        IdentityStageOperationKind::BindIdentity
        | IdentityStageOperationKind::RegisterEnvelopeKeys
        | IdentityStageOperationKind::RotatePqKeyCommitment
        | IdentityStageOperationKind::CoordinateQ17gPairing
        | IdentityStageOperationKind::AdmitDevice
        | IdentityStageOperationKind::RescopeDevice
        | IdentityStageOperationKind::RevokeDevice
        | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
        | IdentityStageOperationKind::RecoverIdentity
        | IdentityStageOperationKind::RotateAuthority => {
            IdentityStageSideEffectDeclaration::Irreversible(
                IdentityStageIrreversibleEffectDeclaration {
                    finality: IdentityStageFinalityDeclaration::Resumable {
                        can_refuse_after_admission: true,
                    },
                    crash_repetition:
                        IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
                },
            )
        }
    }
}

/// Assembles and seals the static pre-fold [`IdentityStageMemberDeclaration`] for `IdentityStageIdentifier::AccountLifecycle`.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-01, IW-02, IW-03, IW-05, IW-07, LC-13, X33, BRANCH-ACCOUNT-LIFECYCLE-DECLARATION-CONSTRUCT
/// // Contract: account_lifecycle_member_declaration returns a sealed IdentityStageMemberDeclaration for AccountLifecycle covering all 11 operations.
/// // Arrange: ACCOUNT_LIFECYCLE_IDENTIFIER.
/// // Act: call account_lifecycle_member_declaration().
/// // Assert: identifier equals ACCOUNT_LIFECYCLE_IDENTIFIER and accepted_operations length equals ACCOUNT_LIFECYCLE_OPERATION_COUNT.
/// use concrete_identity_stage::declaration::{
///     ACCOUNT_LIFECYCLE_IDENTIFIER, ACCOUNT_LIFECYCLE_OPERATION_COUNT,
///     account_lifecycle_member_declaration,
/// };
/// use identity_stage_port::declaration::IdentityStageDeclarationError;
///
/// // Arrange
/// let expected_id = ACCOUNT_LIFECYCLE_IDENTIFIER;
///
/// // Act
/// let decl = account_lifecycle_member_declaration()?;
///
/// // Assert
/// assert_eq!(decl.identifier(), expected_id);
/// assert_eq!(decl.accepted_operations().len(), ACCOUNT_LIFECYCLE_OPERATION_COUNT);
/// # Ok::<(), IdentityStageDeclarationError>(())
/// ```
pub fn account_lifecycle_member_declaration() -> AccountLifecycleMemberDeclarationReturn {
    let operation_side_effects: BTreeMap<
        IdentityStageOperationKind,
        IdentityStageSideEffectDeclaration,
    > = IdentityStageOperationKind::ALL
        .into_iter()
        .map(|operation| {
            (
                operation,
                account_lifecycle_side_effect_for_operation(operation),
            )
        })
        .collect();
    IdentityStageMemberDeclaration::try_new(IdentityStageMemberDeclarationConstructorParams {
        identifier: ACCOUNT_LIFECYCLE_IDENTIFIER,
        accepted_operations: IdentityStageOperationKind::ALL.into_iter().collect(),
        accepted_chain_forms: SuiteChainFormsIdentifier::ALL.into_iter().collect(),
        accepted_intent_forms: SignedIntentFormDescriptor::ALL.into_iter().collect(),
        accepted_handshake_forms: ACCOUNT_LIFECYCLE_ACCEPTED_HANDSHAKE_FORMS
            .into_iter()
            .collect(),
        accepted_pq_commitment_forms: PqKeyCommitmentFormDescriptor::ALL.into_iter().collect(),
        accepted_did_anchor_forms: DidDocumentAnchorFormDescriptor::ALL.into_iter().collect(),
        accepted_recipient_envelope_public_key_forms:
            ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_PUBLIC_KEY_FORMS
                .into_iter()
                .collect(),
        accepted_recipient_pop_forms: ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_POP_FORMS
            .into_iter()
            .collect(),
        accepted_pairwise_public_key_forms: ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_PUBLIC_KEY_FORMS
            .into_iter()
            .collect(),
        accepted_pairwise_pop_forms: ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_POP_FORMS
            .into_iter()
            .collect(),
        accepted_pairwise_wrap_coins_forms: ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_WRAP_COINS_FORMS
            .into_iter()
            .collect(),
        accepted_signing_origins: IdentitySigningOrigin::ALL.into_iter().collect(),
        accepted_device_roles: IdentityDeviceRole::ALL.into_iter().collect(),
        accepted_custody_capabilities: IdentityCustodyCapability::ALL.into_iter().collect(),
        accepted_submission_modes: IdentitySubmissionMode::ALL.into_iter().collect(),
        inner_family_selections: IdentityStageInnerFamilySelection::ALL.into_iter().collect(),
        required_cross_slot_relations: IdentityStageCrossSlotRelation::ALL.into_iter().collect(),
        operation_side_effects,
    })
}

/// Admits validated [`identity_stage_port::declaration::IdentityStagePlanParameters`] against validated [`crate::settings::IdentityStageSettings`] ahead of stage execution.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-01, EC-04, BRANCH-ADMIT-PLAN-VALID
/// // Contract: admit_plan_parameters_for_settings admits a valid BindIdentity plan against default settings and binds its static side-effect declaration.
/// // Arrange: IdentityStageSettings::defaults() and a validated Evm BindIdentity plan.
/// // Act: invoke admit_plan_parameters_for_settings.
/// // Assert: admitted operation_kind is BindIdentity and side_effect_declaration matches account_lifecycle_side_effect_for_operation.
/// use std::collections::BTreeSet;
/// use concrete_identity_stage::declaration::{
///     AccountLifecyclePlanAdmissionParams, account_lifecycle_side_effect_for_operation,
///     admit_plan_parameters_for_settings,
/// };
/// use concrete_identity_stage::settings::IdentityStageSettings;
/// use identity_stage_port::declaration::{
///     BindIdentityPlanParams, IdentityCustodyCapability, IdentityDeviceRole,
///     IdentitySigningOrigin, IdentityStageOperationKind, IdentityStageOperationPlanParams,
///     IdentityStagePlanParameters, IdentityStagePlanParametersConstructorParams,
///     IdentitySubmissionMode,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
/// };
///
/// // Arrange
/// let settings = IdentityStageSettings::defaults();
/// let caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8453,
/// })?;
/// let plan = IdentityStagePlanParameters::try_new(IdentityStagePlanParametersConstructorParams {
///     chain_forms: SuiteChainFormsIdentifier::Evm,
///     caip2_chain_id: caip2,
///     signing_origin: IdentitySigningOrigin::LocalCustodyKey,
///     acting_device_role: IdentityDeviceRole::Root,
///     required_custody_capabilities: BTreeSet::from([IdentityCustodyCapability::Signing]),
///     admit_crash_repetition: false,
///     operation_params: IdentityStageOperationPlanParams::BindIdentity(BindIdentityPlanParams {
///         handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///         submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///     }),
/// })?;
///
/// // Act
/// let admitted = admit_plan_parameters_for_settings(AccountLifecyclePlanAdmissionParams {
///     settings: &settings,
///     plan_params: &plan,
/// })?;
///
/// // Assert
/// assert_eq!(admitted.operation_kind, IdentityStageOperationKind::BindIdentity);
/// assert_eq!(
///     admitted.side_effect_declaration,
///     account_lifecycle_side_effect_for_operation(IdentityStageOperationKind::BindIdentity)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_plan_parameters_for_settings(
    params: AccountLifecyclePlanAdmissionParams<'_>,
) -> AccountLifecyclePlanAdmissionReturn {
    match params.plan_params.operation_params() {
        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(purge) => {
            let settings_max_seconds = params.settings.max_revocation_view_age_seconds();
            if purge.max_view_age_seconds > settings_max_seconds {
                return Err(
                    AccountLifecycleDeclarationError::RevocationViewAgeExceedsSettingsCeiling {
                        requested_seconds: purge.max_view_age_seconds,
                        settings_max_seconds,
                    },
                );
            }
            let settings_minimum_tier = params.settings.minimum_revocation_tier();
            if !purge
                .minimum_revocation_tier
                .satisfies_minimum(settings_minimum_tier)
            {
                return Err(
                    AccountLifecycleDeclarationError::RevocationTierBelowSettingsMinimum {
                        requested_tier: purge.minimum_revocation_tier,
                        settings_minimum_tier,
                    },
                );
            }
        }
        IdentityStageOperationPlanParams::UpgradeCustodyInPlace(upgrade) => {
            let min_version = params.settings.min_custody_adapter_version();
            let max_target_version = params.settings.max_target_custody_adapter_version();
            if upgrade.target_adapter_version <= min_version
                || upgrade.target_adapter_version > max_target_version
            {
                return Err(
                    AccountLifecycleDeclarationError::CustodyUpgradeTargetOutOfSettingsWindow {
                        target_version: upgrade.target_adapter_version,
                        min_version,
                        max_target_version,
                    },
                );
            }
        }
        IdentityStageOperationPlanParams::BindIdentity(_)
        | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
        | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
        | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
        | IdentityStageOperationPlanParams::AdmitDevice(_)
        | IdentityStageOperationPlanParams::RescopeDevice(_)
        | IdentityStageOperationPlanParams::RevokeDevice(_)
        | IdentityStageOperationPlanParams::RecoverIdentity(_)
        | IdentityStageOperationPlanParams::RotateAuthority(_) => {}
    }
    let operation_kind = params.plan_params.operation_kind();
    let side_effect_declaration = account_lifecycle_side_effect_for_operation(operation_kind);
    Ok(AccountLifecycleAdmittedPlan {
        operation_kind,
        side_effect_declaration,
    })
}
