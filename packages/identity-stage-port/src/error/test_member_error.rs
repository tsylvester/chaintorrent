//! Unit tests proving [`super::IdentityStageError`] opaque member-source constructors, typed reference downcasting, and consuming move-only single-use input recovery.

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use crate::declaration::IdentityStageUnconsumedInputs;

use super::interface::{
    IdentityStageDisposition, IdentityStageFailedCapability, IdentityStagePostEffectMemberOutcome,
    IdentityStagePreEffectDisposition, IdentityStagePreEffectRecoveryAction,
    IdentityStageRecoveryAction, IdentityStageSettledRecoveryAction,
    IdentityStageUnconsumedInputForm,
};
use super::mock::{
    IdentityStagePostEffectMemberErrorParamsOverrides,
    IdentityStagePreEffectMemberErrorParamsOverrides, StubIdentityStageMemberError,
    StubIdentityStageMemberErrorParamsOverrides, build_identity_stage_post_effect_member_error,
    build_identity_stage_pre_effect_member_error, build_stub_identity_stage_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct AlternateMemberError {
    reason_tag: u8,
}

impl Display for AlternateMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "alternate_member_error({})", self.reason_tag)
    }
}

impl Error for AlternateMemberError {}

/// Covers: IW-04, IW-05, IW-07, XA-04, X33, BRANCH-ERROR-PRE-EFFECT-MEMBER-SOURCE, BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MATCH, BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MISMATCH, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-PRESENT, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE
/// Contract: from_pre_effect_member_source widens pre-effect disposition and recovery action, preserves opaque member source for matching typed reference downcast while returning None on mismatched types, and moves intact unconsumed single-use inputs (or None) out via into_unconsumed_inputs.
/// Arrange: two pre-effect member-source errors covering ValueRefusal with SignedIntent and PreEffectFailure with None unconsumed inputs, carrying StubIdentityStageMemberError.
/// Act: inspect disposition, capability, recovery action, refusal_detail, has_member_source, outer equality, Error::source, matching and mismatched downcast_member_source_ref, unconsumed_input_form, and consume via into_unconsumed_inputs().
/// Assert: both errors independently match their expected widened outer fields, refusal_detail() is None, has_member_source() is true, outer equality holds across distinct opaque member types, Error::source() and downcast_member_source_ref::<StubIdentityStageMemberError>() match the exact member error, mismatched downcast returns None, and recovered inputs match expected values.
#[test]
fn pre_effect_member_source_preserves_opaque_downcast_and_single_use_recovery() {
    // Arrange
    let member_with_intent =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("wallet_pre_check".to_owned()),
            detail_code: Some(404),
        });
    let member_without_inputs =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("custody_pre_check".to_owned()),
            detail_code: Some(505),
        });
    let error_with_intent = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(IdentityStagePreEffectDisposition::ValueRefusal),
            failed_capability: Some(IdentityStageFailedCapability::ExternalWalletSigning),
            recovery_action: Some(IdentityStagePreEffectRecoveryAction::ReauthenticateOnRootDevice),
            member_source: Some(Box::new(member_with_intent.clone())),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            ))),
        },
    );
    let error_without_inputs = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(IdentityStagePreEffectDisposition::PreEffectFailure),
            failed_capability: Some(IdentityStageFailedCapability::IdentityRecovery),
            recovery_action: Some(IdentityStagePreEffectRecoveryAction::VerifyCustodyAndRollback),
            member_source: Some(Box::new(member_without_inputs.clone())),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::None),
        },
    );
    let expected_outer_with_intent = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(IdentityStagePreEffectDisposition::ValueRefusal),
            failed_capability: Some(IdentityStageFailedCapability::ExternalWalletSigning),
            recovery_action: Some(IdentityStagePreEffectRecoveryAction::ReauthenticateOnRootDevice),
            member_source: Some(Box::new(AlternateMemberError { reason_tag: 1 })),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            ))),
        },
    );
    let expected_recovered_intent = IdentityStageUnconsumedInputs::SignedIntent(Box::new(
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
    ));

    // Act
    let intent_disposition = error_with_intent.disposition();
    let intent_capability = error_with_intent.failed_capability();
    let intent_action = error_with_intent.recovery_action();
    let intent_refusal = error_with_intent.refusal_detail().is_some();
    let intent_has_source = error_with_intent.has_member_source();
    let matches_outer = error_with_intent == expected_outer_with_intent;
    let downcast_match = error_with_intent
        .downcast_member_source_ref::<StubIdentityStageMemberError>()
        .cloned();
    let std_source_downcast = error_with_intent
        .source()
        .and_then(|src| src.downcast_ref::<StubIdentityStageMemberError>())
        .cloned();
    let downcast_mismatch = error_with_intent
        .downcast_member_source_ref::<AlternateMemberError>()
        .is_some();
    let intent_form = error_with_intent.unconsumed_input_form();
    let intent_has_inputs = error_with_intent.has_unconsumed_inputs();
    let recovered_intent = error_with_intent.into_unconsumed_inputs();

    let no_input_disposition = error_without_inputs.disposition();
    let no_input_capability = error_without_inputs.failed_capability();
    let no_input_action = error_without_inputs.recovery_action();
    let no_input_refusal = error_without_inputs.refusal_detail().is_some();
    let no_input_has_source = error_without_inputs.has_member_source();
    let no_input_downcast = error_without_inputs
        .downcast_member_source_ref::<StubIdentityStageMemberError>()
        .cloned();
    let no_input_form = error_without_inputs.unconsumed_input_form();
    let no_input_has_inputs = error_without_inputs.has_unconsumed_inputs();
    let recovered_none = error_without_inputs.into_unconsumed_inputs();

    // Assert
    assert_eq!(intent_disposition, IdentityStageDisposition::ValueRefusal);
    assert_eq!(
        intent_capability,
        IdentityStageFailedCapability::ExternalWalletSigning
    );
    assert_eq!(
        intent_action,
        IdentityStageRecoveryAction::ReauthenticateOnRootDevice
    );
    assert!(!intent_refusal);
    assert!(intent_has_source);
    assert!(matches_outer);
    assert_eq!(downcast_match, Some(member_with_intent.clone()));
    assert_eq!(std_source_downcast, Some(member_with_intent));
    assert!(!downcast_mismatch);
    assert_eq!(
        intent_form,
        IdentityStageUnconsumedInputForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712)
    );
    assert!(intent_has_inputs);
    assert_eq!(recovered_intent, expected_recovered_intent);
    assert_eq!(
        no_input_disposition,
        IdentityStageDisposition::PreEffectFailure
    );
    assert_eq!(
        no_input_capability,
        IdentityStageFailedCapability::IdentityRecovery
    );
    assert_eq!(
        no_input_action,
        IdentityStageRecoveryAction::VerifyCustodyAndRollback
    );
    assert!(!no_input_refusal);
    assert!(no_input_has_source);
    assert_eq!(no_input_downcast, Some(member_without_inputs));
    assert_eq!(no_input_form, IdentityStageUnconsumedInputForm::None);
    assert!(!no_input_has_inputs);
    assert_eq!(recovered_none, IdentityStageUnconsumedInputs::None);
} // pre_effect_member_source_preserves_opaque_downcast_and_single_use_recovery

/// Covers: IW-02, IW-06, EC-04, XA-04, BRANCH-ERROR-POST-EFFECT-SETTLED-MEMBER-SOURCE, BRANCH-ERROR-POST-EFFECT-AMBIGUOUS-MEMBER-SOURCE, BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MATCH, BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MISMATCH, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE
/// Contract: from_post_effect_member_source fixes SettledPostEffectFailure with widened settled recovery action on SettledPostEffect and AmbiguousInFlightFailure with ReconcileInFlightStage on AmbiguousInFlight, preserves opaque member source downcasting, and fixes unconsumed inputs to None.
/// Arrange: settled and ambiguous post-effect member errors carrying distinct StubIdentityStageMemberError instances.
/// Act: inspect disposition, capability, recovery action, refusal_detail, has_member_source, matching/mismatched downcast_member_source_ref, unconsumed_input_form, and consume via into_unconsumed_inputs().
/// Assert: settled error holds SettledPostEffectFailure and CompleteRevokedDevicePurge; ambiguous error holds AmbiguousInFlightFailure and ReconcileInFlightStage; both downcast intact, return None on mismatched type, and yield IdentityStageUnconsumedInputs::None.
#[test]
fn post_effect_member_source_fixes_settled_and_ambiguous_outcomes_with_none_unconsumed_inputs() {
    // Arrange
    let settled_member =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("settled_purge_failure".to_owned()),
            detail_code: Some(601),
        });
    let ambiguous_member =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("in_flight_chain_timeout".to_owned()),
            detail_code: Some(602),
        });
    let settled_error = build_identity_stage_post_effect_member_error(
        IdentityStagePostEffectMemberErrorParamsOverrides {
            outcome: Some(IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                recovery_action: IdentityStageSettledRecoveryAction::CompleteRevokedDevicePurge,
            }),
            failed_capability: Some(IdentityStageFailedCapability::RevokedDeviceLocalPurge),
            member_source: Some(Box::new(settled_member.clone())),
        },
    );
    let ambiguous_error = build_identity_stage_post_effect_member_error(
        IdentityStagePostEffectMemberErrorParamsOverrides {
            outcome: Some(IdentityStagePostEffectMemberOutcome::AmbiguousInFlight),
            failed_capability: Some(IdentityStageFailedCapability::DeviceRegistryControl),
            member_source: Some(Box::new(ambiguous_member.clone())),
        },
    );

    // Act
    let settled_disposition = settled_error.disposition();
    let settled_capability = settled_error.failed_capability();
    let settled_action = settled_error.recovery_action();
    let settled_refusal_none = settled_error.refusal_detail().is_none();
    let settled_has_source = settled_error.has_member_source();
    let settled_downcast = settled_error
        .downcast_member_source_ref::<StubIdentityStageMemberError>()
        .cloned();
    let settled_mismatch = settled_error
        .downcast_member_source_ref::<AlternateMemberError>()
        .is_none();
    let settled_form = settled_error.unconsumed_input_form();
    let settled_has_inputs = settled_error.has_unconsumed_inputs();
    let settled_recovered = settled_error.into_unconsumed_inputs();

    let ambiguous_disposition = ambiguous_error.disposition();
    let ambiguous_capability = ambiguous_error.failed_capability();
    let ambiguous_action = ambiguous_error.recovery_action();
    let ambiguous_refusal_none = ambiguous_error.refusal_detail().is_none();
    let ambiguous_has_source = ambiguous_error.has_member_source();
    let ambiguous_downcast = ambiguous_error
        .downcast_member_source_ref::<StubIdentityStageMemberError>()
        .cloned();
    let ambiguous_mismatch = ambiguous_error
        .downcast_member_source_ref::<AlternateMemberError>()
        .is_none();
    let ambiguous_form = ambiguous_error.unconsumed_input_form();
    let ambiguous_has_inputs = ambiguous_error.has_unconsumed_inputs();
    let ambiguous_recovered = ambiguous_error.into_unconsumed_inputs();

    // Assert
    assert_eq!(
        settled_disposition,
        IdentityStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled_capability,
        IdentityStageFailedCapability::RevokedDeviceLocalPurge
    );
    assert_eq!(
        settled_action,
        IdentityStageRecoveryAction::CompleteRevokedDevicePurge
    );
    assert!(settled_refusal_none);
    assert!(settled_has_source);
    assert_eq!(settled_downcast, Some(settled_member));
    assert!(settled_mismatch);
    assert_eq!(settled_form, IdentityStageUnconsumedInputForm::None);
    assert!(!settled_has_inputs);
    assert_eq!(settled_recovered, IdentityStageUnconsumedInputs::None);

    assert_eq!(
        ambiguous_disposition,
        IdentityStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous_capability,
        IdentityStageFailedCapability::DeviceRegistryControl
    );
    assert_eq!(
        ambiguous_action,
        IdentityStageRecoveryAction::ReconcileInFlightStage
    );
    assert!(ambiguous_refusal_none);
    assert!(ambiguous_has_source);
    assert_eq!(ambiguous_downcast, Some(ambiguous_member));
    assert!(ambiguous_mismatch);
    assert_eq!(ambiguous_form, IdentityStageUnconsumedInputForm::None);
    assert!(!ambiguous_has_inputs);
    assert_eq!(ambiguous_recovered, IdentityStageUnconsumedInputs::None);
} // post_effect_member_source_fixes_settled_and_ambiguous_outcomes_with_none_unconsumed_inputs
