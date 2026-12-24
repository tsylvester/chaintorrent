//! Reusable `test-support` builders for admission policy context, move-only `XA-02` presence nonce and caller authority, value-constructor params, and admission request slots in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use custody_port::declaration::DeviceRole;
use firewall_port::declaration::FirewallPortMappingPolicy;
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcPresenceConfirmationSurface, MIN_PRESENCE_NONCE_BYTES,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier,
    build_principal_id,
};
use seed_host_port::declaration::SeedHostIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::declaration::{
    ChainNetworkProfileIdentifier, InstrumentationLevelIdentifier, SettingIdentifier,
    SettingScopeIdentifier, SettingsSurfaceIdentifier, TraceExportTargetIdentifier,
};

use super::interface::{
    ProposedSettingTarget, ProposedSettingUpdate, RawSettingsAdmissionCallerParams, SettingValue,
    SettingValueJsonConstructorParams, SettingsAdmissionCaller, SettingsAdmissionDeps,
    SettingsAdmissionParams, SettingsAdmissionPolicyContext,
    SettingsAdmissionPolicyContextConstructorParams, ValidatedCallerAuthority,
    ValidatedDeploymentTierFloor, ValidatedPresenceConfirmationNonce,
    ValidatedPresenceConfirmationNonceConstructorParams, ValidatedPublisherIssuancePolicy,
    ValidatedSettingsAdmissionCallerParams, ValidatedSettingsAdmissionPolicyContextParams,
    ValidatedStoreRootSet,
};
use super::mock_policies::{
    ValidatedPublisherIssuancePolicyConstructorParamsOverrides,
    build_validated_publisher_issuance_policy,
};
use super::mock_values::{
    ValidatedStoreRootSetConstructorParamsOverrides, build_validated_store_root_set,
};

pub(super) fn build_default_presence_nonce_wrapper() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
        }),
        material: Some(SingleUseMaterial::Public(vec![
            0x5A_u8;
            MIN_PRESENCE_NONCE_BYTES
        ])),
    })
}

/// Optional field overrides for [`build_settings_admission_policy_context_constructor_params`] and [`build_settings_admission_policy_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsAdmissionPolicyContextConstructorParamsOverrides {
    /// Optional replacement deployment priced flag.
    pub deployment_is_priced: Option<bool>,
    /// Optional replacement deployment minimum settlement tier.
    pub deployment_minimum_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement device role.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement active network profile.
    pub current_network_profile: Option<ChainNetworkProfileIdentifier>,
    /// Optional replacement active external wallet.
    pub current_external_wallet: Option<Option<WalletIdentifier>>,
    /// Optional replacement active publisher issuance policy.
    pub current_publisher_issuance_policy: Option<ValidatedPublisherIssuancePolicy>,
    /// Optional replacement active cache-only mode flag.
    pub current_cache_only_mode: Option<bool>,
    /// Optional replacement active automatic grant requests flag.
    pub current_automatic_grant_requests: Option<bool>,
    /// Optional replacement active ciphertext prefetch flag.
    pub current_prefetch_ciphertext: Option<bool>,
    /// Optional replacement active First Finder bootstrap flag.
    pub current_first_finder_bootstrap: Option<bool>,
    /// Optional replacement active port-mapping policy.
    pub current_port_mapping_policy: Option<FirewallPortMappingPolicy>,
    /// Optional replacement active instrumentation level.
    pub current_instrumentation_level: Option<InstrumentationLevelIdentifier>,
    /// Optional replacement active trace export target.
    pub current_trace_export_target: Option<TraceExportTargetIdentifier>,
    /// Optional replacement active seed-host member.
    pub current_seed_host_member: Option<SeedHostIdentifier>,
    /// Optional replacement active `rqbit` endpoint presence flag.
    pub current_rqbit_endpoint_present: Option<bool>,
    /// Optional replacement active six-store-root set.
    pub current_store_roots: Option<ValidatedStoreRootSet>,
    /// Optional replacement stage idempotency key.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement lease fencing token.
    pub fencing_token: Option<Option<FencingToken>>,
}

/// Builds a valid [`SettingsAdmissionPolicyContextConstructorParams`].
#[must_use]
pub fn build_settings_admission_policy_context_constructor_params(
    overrides: SettingsAdmissionPolicyContextConstructorParamsOverrides,
) -> SettingsAdmissionPolicyContextConstructorParams {
    let deployment_is_priced = overrides.deployment_is_priced.unwrap_or(false);
    let deployment_minimum_tier =
        overrides
            .deployment_minimum_tier
            .unwrap_or(if deployment_is_priced {
                SettlementTierIdentifier::Soft
            } else {
                SettlementTierIdentifier::Included
            });
    SettingsAdmissionPolicyContextConstructorParams {
        deployment_is_priced,
        deployment_minimum_tier,
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        current_network_profile: overrides
            .current_network_profile
            .unwrap_or(ChainNetworkProfileIdentifier::BaseMainnet),
        current_external_wallet: overrides.current_external_wallet.unwrap_or(None),
        current_publisher_issuance_policy: overrides
            .current_publisher_issuance_policy
            .unwrap_or_else(|| {
                build_validated_publisher_issuance_policy(
                    ValidatedPublisherIssuancePolicyConstructorParamsOverrides::default(),
                )
            }),
        current_cache_only_mode: overrides.current_cache_only_mode.unwrap_or(false),
        current_automatic_grant_requests: overrides
            .current_automatic_grant_requests
            .unwrap_or(false),
        current_prefetch_ciphertext: overrides.current_prefetch_ciphertext.unwrap_or(false),
        current_first_finder_bootstrap: overrides.current_first_finder_bootstrap.unwrap_or(false),
        current_port_mapping_policy: overrides
            .current_port_mapping_policy
            .unwrap_or(FirewallPortMappingPolicy::Off),
        current_instrumentation_level: overrides
            .current_instrumentation_level
            .unwrap_or(InstrumentationLevelIdentifier::LocalOnly),
        current_trace_export_target: overrides
            .current_trace_export_target
            .unwrap_or(TraceExportTargetIdentifier::None),
        current_seed_host_member: overrides
            .current_seed_host_member
            .unwrap_or(SeedHostIdentifier::Owned),
        current_rqbit_endpoint_present: overrides.current_rqbit_endpoint_present.unwrap_or(false),
        current_store_roots: overrides.current_store_roots.unwrap_or_else(|| {
            build_validated_store_root_set(
                ValidatedStoreRootSetConstructorParamsOverrides::default(),
            )
        }),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or(None),
        fencing_token: overrides.fencing_token.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_validated_settings_admission_policy_context_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedSettingsAdmissionPolicyContextParamsOverrides {
    /// Optional replacement deployment tier floor.
    pub tier_floor: Option<ValidatedDeploymentTierFloor>,
    /// Optional replacement device role.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement active network profile.
    pub current_network_profile: Option<ChainNetworkProfileIdentifier>,
    /// Optional replacement active external wallet.
    pub current_external_wallet: Option<Option<WalletIdentifier>>,
    /// Optional replacement active publisher issuance policy.
    pub current_publisher_issuance_policy: Option<ValidatedPublisherIssuancePolicy>,
    /// Optional replacement active cache-only mode flag.
    pub current_cache_only_mode: Option<bool>,
    /// Optional replacement active automatic grant requests flag.
    pub current_automatic_grant_requests: Option<bool>,
    /// Optional replacement active ciphertext prefetch flag.
    pub current_prefetch_ciphertext: Option<bool>,
    /// Optional replacement active First Finder bootstrap flag.
    pub current_first_finder_bootstrap: Option<bool>,
    /// Optional replacement active port-mapping policy.
    pub current_port_mapping_policy: Option<FirewallPortMappingPolicy>,
    /// Optional replacement active instrumentation level.
    pub current_instrumentation_level: Option<InstrumentationLevelIdentifier>,
    /// Optional replacement active trace export target.
    pub current_trace_export_target: Option<TraceExportTargetIdentifier>,
    /// Optional replacement active seed-host member.
    pub current_seed_host_member: Option<SeedHostIdentifier>,
    /// Optional replacement active `rqbit` endpoint presence flag.
    pub current_rqbit_endpoint_present: Option<bool>,
    /// Optional replacement active six-store-root set.
    pub current_store_roots: Option<ValidatedStoreRootSet>,
    /// Optional replacement stage idempotency key.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement lease fencing token.
    pub fencing_token: Option<Option<FencingToken>>,
}

/// Builds a valid [`ValidatedSettingsAdmissionPolicyContextParams`].
#[must_use]
pub fn build_validated_settings_admission_policy_context_params(
    overrides: ValidatedSettingsAdmissionPolicyContextParamsOverrides,
) -> ValidatedSettingsAdmissionPolicyContextParams {
    ValidatedSettingsAdmissionPolicyContextParams {
        tier_floor: overrides
            .tier_floor
            .unwrap_or(ValidatedDeploymentTierFloor::Unpriced {
                minimum_tier: SettlementTierIdentifier::Included,
            }),
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        current_network_profile: overrides
            .current_network_profile
            .unwrap_or(ChainNetworkProfileIdentifier::BaseMainnet),
        current_external_wallet: overrides.current_external_wallet.unwrap_or(None),
        current_publisher_issuance_policy: overrides
            .current_publisher_issuance_policy
            .unwrap_or_else(|| {
                build_validated_publisher_issuance_policy(
                    ValidatedPublisherIssuancePolicyConstructorParamsOverrides::default(),
                )
            }),
        current_cache_only_mode: overrides.current_cache_only_mode.unwrap_or(false),
        current_automatic_grant_requests: overrides
            .current_automatic_grant_requests
            .unwrap_or(false),
        current_prefetch_ciphertext: overrides.current_prefetch_ciphertext.unwrap_or(false),
        current_first_finder_bootstrap: overrides.current_first_finder_bootstrap.unwrap_or(false),
        current_port_mapping_policy: overrides
            .current_port_mapping_policy
            .unwrap_or(FirewallPortMappingPolicy::Off),
        current_instrumentation_level: overrides
            .current_instrumentation_level
            .unwrap_or(InstrumentationLevelIdentifier::LocalOnly),
        current_trace_export_target: overrides
            .current_trace_export_target
            .unwrap_or(TraceExportTargetIdentifier::None),
        current_seed_host_member: overrides
            .current_seed_host_member
            .unwrap_or(SeedHostIdentifier::Owned),
        current_rqbit_endpoint_present: overrides.current_rqbit_endpoint_present.unwrap_or(false),
        current_store_roots: overrides.current_store_roots.unwrap_or_else(|| {
            build_validated_store_root_set(
                ValidatedStoreRootSetConstructorParamsOverrides::default(),
            )
        }),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or(None),
        fencing_token: overrides.fencing_token.unwrap_or(None),
    }
}

/// Builds a validated [`SettingsAdmissionPolicyContext`] via [`SettingsAdmissionPolicyContext::try_new`].
#[must_use]
pub fn build_settings_admission_policy_context(
    overrides: SettingsAdmissionPolicyContextConstructorParamsOverrides,
) -> SettingsAdmissionPolicyContext {
    SettingsAdmissionPolicyContext::try_new(
        build_settings_admission_policy_context_constructor_params(overrides),
    )
    .expect("built SettingsAdmissionPolicyContextConstructorParams satisfy deployment tier rules")
}

/// Optional field overrides for [`build_validated_presence_confirmation_nonce_constructor_params`] and [`build_validated_presence_confirmation_nonce`].
#[derive(Debug, Default)]
pub struct ValidatedPresenceConfirmationNonceConstructorParamsOverrides {
    /// Optional replacement control surface.
    pub surface: Option<SettingsSurfaceIdentifier>,
    /// Optional replacement attributed setting.
    pub setting: Option<Option<SettingIdentifier>>,
    /// Optional replacement attributed scope.
    pub scope: Option<Option<SettingScopeIdentifier>>,
    /// Optional replacement move-only presence nonce wrapper.
    pub wrapper: Option<SingleUseWrapper>,
}

/// Builds a valid [`ValidatedPresenceConfirmationNonceConstructorParams`].
#[must_use]
pub fn build_validated_presence_confirmation_nonce_constructor_params(
    overrides: ValidatedPresenceConfirmationNonceConstructorParamsOverrides,
) -> ValidatedPresenceConfirmationNonceConstructorParams {
    ValidatedPresenceConfirmationNonceConstructorParams {
        surface: overrides.surface.unwrap_or(SettingsSurfaceIdentifier::Cli),
        setting: overrides.setting.unwrap_or(None),
        scope: overrides.scope.unwrap_or(None),
        wrapper: overrides
            .wrapper
            .unwrap_or_else(build_default_presence_nonce_wrapper),
    }
}

/// Builds a validated move-only [`ValidatedPresenceConfirmationNonce`] via [`ValidatedPresenceConfirmationNonce::try_new`].
#[must_use]
pub fn build_validated_presence_confirmation_nonce(
    overrides: ValidatedPresenceConfirmationNonceConstructorParamsOverrides,
) -> ValidatedPresenceConfirmationNonce {
    ValidatedPresenceConfirmationNonce::try_new(
        build_validated_presence_confirmation_nonce_constructor_params(overrides),
    )
    .expect("built ValidatedPresenceConfirmationNonceConstructorParams carry valid 32-byte nonce")
}

/// Optional field overrides for [`build_raw_settings_admission_caller_params`].
#[derive(Debug, Default)]
pub struct RawSettingsAdmissionCallerParamsOverrides {
    /// Optional replacement control surface.
    pub surface: Option<SettingsSurfaceIdentifier>,
    /// Optional replacement authority tier.
    pub authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional replacement caller principal.
    pub principal: Option<Option<PrincipalId>>,
    /// Optional replacement daemon confirmation surface.
    pub confirmation_surface: Option<Option<IpcPresenceConfirmationSurface>>,
    /// Optional replacement move-only presence nonce wrapper.
    pub presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`RawSettingsAdmissionCallerParams`] with control-principal and local-presence credentials.
#[must_use]
pub fn build_raw_settings_admission_caller_params(
    overrides: RawSettingsAdmissionCallerParamsOverrides,
) -> RawSettingsAdmissionCallerParams {
    RawSettingsAdmissionCallerParams {
        surface: overrides.surface.unwrap_or(SettingsSurfaceIdentifier::Cli),
        authority_tier: overrides
            .authority_tier
            .unwrap_or(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        principal: overrides.principal.unwrap_or_else(|| {
            Some(build_principal_id(
                PrincipalIdConstructorParamsOverrides::default(),
            ))
        }),
        confirmation_surface: overrides
            .confirmation_surface
            .unwrap_or(Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)),
        presence_nonce: overrides
            .presence_nonce
            .unwrap_or_else(|| Some(build_default_presence_nonce_wrapper())),
    }
}

/// Optional field overrides for [`build_validated_settings_admission_caller_params`] and [`build_settings_admission_caller`].
#[derive(Debug, Default)]
pub struct ValidatedSettingsAdmissionCallerParamsOverrides {
    /// Optional replacement control surface.
    pub surface: Option<SettingsSurfaceIdentifier>,
    /// Optional replacement validated caller authority union.
    pub authority: Option<ValidatedCallerAuthority>,
}

/// Builds a valid [`ValidatedSettingsAdmissionCallerParams`].
#[must_use]
pub fn build_validated_settings_admission_caller_params(
    overrides: ValidatedSettingsAdmissionCallerParamsOverrides,
) -> ValidatedSettingsAdmissionCallerParams {
    ValidatedSettingsAdmissionCallerParams {
        surface: overrides.surface.unwrap_or(SettingsSurfaceIdentifier::Cli),
        authority: overrides.authority.unwrap_or_else(|| {
            ValidatedCallerAuthority::ControlPrincipalWithPresence {
                principal: build_principal_id(PrincipalIdConstructorParamsOverrides::default()),
                confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                presence_nonce: build_validated_presence_confirmation_nonce(
                    ValidatedPresenceConfirmationNonceConstructorParamsOverrides::default(),
                ),
            }
        }),
    }
}

/// Builds a valid move-only [`SettingsAdmissionCaller`] via [`SettingsAdmissionCaller::from_validated`].
#[must_use]
pub fn build_settings_admission_caller(
    overrides: ValidatedSettingsAdmissionCallerParamsOverrides,
) -> SettingsAdmissionCaller {
    SettingsAdmissionCaller::from_validated(build_validated_settings_admission_caller_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_setting_value_json_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingValueJsonConstructorParamsOverrides {
    /// Optional replacement target catalogue setting identifier.
    pub setting: Option<SettingIdentifier>,
}

/// Builds a valid [`SettingValueJsonConstructorParams`] from a handed `raw_value` borrow ahead of overrides.
#[must_use]
pub fn build_setting_value_json_constructor_params<'a>(
    raw_value: &'a serde_json::Value,
    overrides: SettingValueJsonConstructorParamsOverrides,
) -> SettingValueJsonConstructorParams<'a> {
    SettingValueJsonConstructorParams {
        setting: overrides
            .setting
            .unwrap_or(SettingIdentifier::PinLiveProjectArtifacts),
        raw_value,
    }
}

/// Optional overrides placeholder for [`build_settings_admission_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingsAdmissionDepsOverrides {}

/// Builds a valid fieldless [`SettingsAdmissionDeps`].
#[must_use]
pub const fn build_settings_admission_deps(
    _overrides: SettingsAdmissionDepsOverrides,
) -> SettingsAdmissionDeps {
    SettingsAdmissionDeps {}
}

/// Optional field overrides for [`build_settings_admission_params`].
#[derive(Debug, Default)]
pub struct SettingsAdmissionParamsOverrides {
    /// Optional replacement baseline policy context.
    pub policy_context: Option<SettingsAdmissionPolicyContext>,
    /// Optional replacement move-only caller authority record.
    pub caller: Option<SettingsAdmissionCaller>,
}

/// Builds a valid move-only [`SettingsAdmissionParams`].
#[must_use]
pub fn build_settings_admission_params(
    overrides: SettingsAdmissionParamsOverrides,
) -> SettingsAdmissionParams {
    SettingsAdmissionParams {
        policy_context: overrides.policy_context.unwrap_or_else(|| {
            build_settings_admission_policy_context(
                SettingsAdmissionPolicyContextConstructorParamsOverrides::default(),
            )
        }),
        caller: overrides.caller.unwrap_or_else(|| {
            build_settings_admission_caller(
                ValidatedSettingsAdmissionCallerParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_proposed_setting_update`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProposedSettingUpdateOverrides {
    /// Optional replacement target setting or raw key.
    pub target: Option<ProposedSettingTarget>,
    /// Optional replacement candidate setting value.
    pub value: Option<SettingValue>,
}

/// Builds a valid [`ProposedSettingUpdate`] targeting `PinLiveProjectArtifacts`.
#[must_use]
pub fn build_proposed_setting_update(
    overrides: ProposedSettingUpdateOverrides,
) -> ProposedSettingUpdate {
    ProposedSettingUpdate {
        target: overrides.target.unwrap_or(ProposedSettingTarget::Declared(
            SettingIdentifier::PinLiveProjectArtifacts,
        )),
        value: overrides.value.unwrap_or(SettingValue::BooleanToggle(true)),
    }
}
