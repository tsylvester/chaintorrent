//! Unit tests for `admit_settings_mutation` `XA-02` caller authority and exposure gating in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use custody_port::declaration::DeviceRole;
use ipc_port::declaration::IpcCallerAuthorityTier;

use crate::declaration::{
    SettingIdentifier, SettingScopeIdentifier, SettingValueDomainKind, SettingsSurfaceIdentifier,
};
use crate::error::{SettingsConstraintViolationKind, SettingsLocalRefusalCause};

use super::test::{assert_default_nonce_recovered_intact, expected_admit_local_error};
use super::{
    ProposedSettingTarget, ProposedSettingUpdate, ProposedSettingsSnapshotOverrides,
    RawSettingsAdmissionCallerParamsOverrides, SettingValue, SettingsAdmissionCaller,
    SettingsAdmissionDepsOverrides, SettingsAdmissionParamsOverrides, SettingsAdmissionPayload,
    SettingsAdmissionPolicyContextConstructorParamsOverrides, ValidatedCallerAuthority,
    ValidatedDevicePairingPolicyConstructorParamsOverrides,
    ValidatedSettingsAdmissionCallerParamsOverrides, admit_settings_mutation,
    build_proposed_setting_update, build_proposed_settings_snapshot,
    build_raw_settings_admission_caller_params, build_settings_admission_caller,
    build_settings_admission_deps, build_settings_admission_params,
    build_settings_admission_policy_context, build_validated_device_pairing_policy,
};

/// Covers: ST-03@v2, XA-02, BRANCH-ADMIT-CONTROL-PRINCIPAL-REQUIRED@v2, BRANCH-ADMIT-LOCAL-PRESENCE-REQUIRED@v2, BRANCH-ADMIT-ROOT-DEVICE-ONLY-REFUSED@v2
/// Contract: admit_settings_mutation refuses AnyLocalCaller or missing principal with ControlPrincipalRequired, refuses presence-required updates and FullSnapshot lacking daemon presence confirmation with LocalPresenceRequired, and refuses RootDeviceOnly settings on Reader devices with RootDeviceOnlySetting.
/// Arrange: AnyLocalCaller, ControlPrincipal without presence nonce targeting a presence-required setting and a FullSnapshot, and a Reader policy context targeting IdentityDevicePairingAction.
/// Act: invoke admit_settings_mutation across all three authority/exposure cases.
/// Assert: exact whole SettingsCatalogueError equality holds for ControlPrincipalRequired, LocalPresenceRequired, and RootDeviceOnlySetting with intact presence nonce recovery.
#[test]
fn admit_enforces_control_principal_local_presence_and_root_device_only_rules() {
    // Arrange
    let deps = build_settings_admission_deps(SettingsAdmissionDepsOverrides::default());
    let unauthenticated =
        build_settings_admission_caller(ValidatedSettingsAdmissionCallerParamsOverrides {
            surface: Some(SettingsSurfaceIdentifier::Ipc),
            authority: Some(ValidatedCallerAuthority::AnyLocalCaller),
        });
    let no_presence = SettingsAdmissionCaller::from_raw(
        build_raw_settings_admission_caller_params(RawSettingsAdmissionCallerParamsOverrides {
            surface: Some(SettingsSurfaceIdentifier::Cli),
            authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
            confirmation_surface: Some(None),
            presence_nonce: Some(None),
            ..Default::default()
        }),
    );
    let no_presence_snapshot = SettingsAdmissionCaller::from_raw(
        build_raw_settings_admission_caller_params(RawSettingsAdmissionCallerParamsOverrides {
            surface: Some(SettingsSurfaceIdentifier::Desktop),
            authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
            confirmation_surface: Some(None),
            presence_nonce: Some(None),
            ..Default::default()
        }),
    );
    let reader_context = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            device_role: Some(DeviceRole::Reader),
            ..Default::default()
        },
    );

    // Act
    let cp_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides {
            caller: Some(unauthenticated),
            ..Default::default()
        }),
        SettingsAdmissionPayload::SingleUpdate(build_proposed_setting_update(Default::default())),
    )
    .expect_err("AnyLocalCaller must be refused");
    let lp_setting_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides {
            caller: Some(no_presence),
            ..Default::default()
        }),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::AutomaticGrantRequests),
            value: SettingValue::BooleanToggle(true),
        }),
    )
    .expect_err("presence-required setting without presence nonce must be refused");
    let lp_snapshot_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides {
            caller: Some(no_presence_snapshot),
            ..Default::default()
        }),
        SettingsAdmissionPayload::FullSnapshot(build_proposed_settings_snapshot(
            ProposedSettingsSnapshotOverrides::default(),
        )),
    )
    .expect_err("FullSnapshot without presence nonce must be refused");
    let root_only_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides {
            policy_context: Some(reader_context),
            ..Default::default()
        }),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::IdentityDevicePairingAction),
            value: SettingValue::DevicePairingPolicy(build_validated_device_pairing_policy(
                ValidatedDevicePairingPolicyConstructorParamsOverrides::default(),
            )),
        }),
    )
    .expect_err("RootDeviceOnly setting on Reader device must be refused");

    // Assert
    assert_eq!(
        cp_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Ipc,
            Some(SettingIdentifier::PinLiveProjectArtifacts),
            None,
            SettingsLocalRefusalCause::ControlPrincipalRequired {
                surface: SettingsSurfaceIdentifier::Ipc,
                setting: Some(SettingIdentifier::PinLiveProjectArtifacts),
            },
            false,
        )
    );
    assert_eq!(
        lp_setting_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::AutomaticGrantRequests),
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: Some(SettingIdentifier::AutomaticGrantRequests),
                scope: Some(SettingScopeIdentifier::Identity),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            false,
        )
    );
    assert_eq!(
        lp_snapshot_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Desktop,
            None,
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Desktop,
                setting: None,
                scope: None,
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            false,
        )
    );
    assert_eq!(
        root_only_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::IdentityDevicePairingAction),
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::IdentityDevicePairingAction,
                violation: SettingsConstraintViolationKind::RootDeviceOnlySetting,
                expected_domain: Some(SettingValueDomainKind::DevicePairingPolicy),
                bound_field: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(root_only_err);
} // admit_enforces_control_principal_local_presence_and_root_device_only_rules
