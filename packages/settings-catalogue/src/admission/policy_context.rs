//! Implementation for [`SettingsAdmissionPolicyContext`] in [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use custody_port::declaration::DeviceRole;
use firewall_port::declaration::FirewallPortMappingPolicy;
use platform_paths_port::declaration::PathSyntaxKind;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use seed_host_port::declaration::SeedHostIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::declaration::{
    ChainNetworkProfileIdentifier, InstrumentationLevelIdentifier, SettingIdentifier,
    SettingValueDomainKind, TraceExportTargetIdentifier,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsConstraintViolationKind,
    SettingsLocalRefusalCause,
};

use super::interface_identifiers::SettingsAdmissionPolicyContextReturn;
use super::interface_mutation::{
    SettingsAdmissionPolicyContext, SettingsAdmissionPolicyContextConstructorParams,
    ValidatedDeploymentTierFloor, ValidatedSettingsAdmissionPolicyContextParams,
};
use super::interface_values_paths::ValidatedStoreRootSet;
use super::interface_values_policies::ValidatedPublisherIssuancePolicy;
use super::values_paths::setting_failure_context;

impl SettingsAdmissionPolicyContext {
    /// Validates baseline policy context enforcing `deployment_minimum_tier.validate_for_deployment_pricing(deployment_is_priced)` (`ST-01`, `ST-03`).
    pub fn try_new(
        params: SettingsAdmissionPolicyContextConstructorParams,
    ) -> SettingsAdmissionPolicyContextReturn {
        if params
            .deployment_minimum_tier
            .validate_for_deployment_pricing(params.deployment_is_priced)
            .is_err()
        {
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::ConstraintViolation {
                        setting: SettingIdentifier::StricterLocalSettlementTier,
                        violation: SettingsConstraintViolationKind::LooserLocalSettlementTier,
                        expected_domain: Some(SettingValueDomainKind::OptionalSettlementTier),
                        bound_field: None,
                    },
                    context: setting_failure_context(
                        SettingIdentifier::StricterLocalSettlementTier,
                    ),
                    unconsumed_single_use_input: None,
                },
            ));
        }
        Ok(Self {
            deployment_is_priced: params.deployment_is_priced,
            deployment_minimum_tier: params.deployment_minimum_tier,
            device_role: params.device_role,
            current_network_profile: params.current_network_profile,
            current_external_wallet: params.current_external_wallet,
            current_publisher_issuance_policy: params.current_publisher_issuance_policy,
            current_cache_only_mode: params.current_cache_only_mode,
            current_automatic_grant_requests: params.current_automatic_grant_requests,
            current_prefetch_ciphertext: params.current_prefetch_ciphertext,
            current_first_finder_bootstrap: params.current_first_finder_bootstrap,
            current_port_mapping_policy: params.current_port_mapping_policy,
            current_instrumentation_level: params.current_instrumentation_level,
            current_trace_export_target: params.current_trace_export_target,
            current_seed_host_member: params.current_seed_host_member,
            current_rqbit_endpoint_present: params.current_rqbit_endpoint_present,
            current_store_roots: params.current_store_roots,
            stage_idempotency_key: params.stage_idempotency_key,
            fencing_token: params.fencing_token,
        })
    }

    /// Infallibly constructs a validated admission policy context from [`ValidatedDeploymentTierFloor`] and [`ValidatedStoreRootSet`].
    #[must_use]
    pub fn from_validated(params: ValidatedSettingsAdmissionPolicyContextParams) -> Self {
        let (deployment_is_priced, deployment_minimum_tier) = match params.tier_floor {
            ValidatedDeploymentTierFloor::Unpriced { minimum_tier } => (false, minimum_tier),
            ValidatedDeploymentTierFloor::Priced { minimum_tier } => {
                (true, minimum_tier.into_settlement_tier())
            }
        };
        Self {
            deployment_is_priced,
            deployment_minimum_tier,
            device_role: params.device_role,
            current_network_profile: params.current_network_profile,
            current_external_wallet: params.current_external_wallet,
            current_publisher_issuance_policy: params.current_publisher_issuance_policy,
            current_cache_only_mode: params.current_cache_only_mode,
            current_automatic_grant_requests: params.current_automatic_grant_requests,
            current_prefetch_ciphertext: params.current_prefetch_ciphertext,
            current_first_finder_bootstrap: params.current_first_finder_bootstrap,
            current_port_mapping_policy: params.current_port_mapping_policy,
            current_instrumentation_level: params.current_instrumentation_level,
            current_trace_export_target: params.current_trace_export_target,
            current_seed_host_member: params.current_seed_host_member,
            current_rqbit_endpoint_present: params.current_rqbit_endpoint_present,
            current_store_roots: params.current_store_roots,
            stage_idempotency_key: params.stage_idempotency_key,
            fencing_token: params.fencing_token,
        }
    }

    /// Returns whether the active deployment is priced.
    #[must_use]
    pub const fn deployment_is_priced(&self) -> bool {
        self.deployment_is_priced
    }

    /// Returns the deployment's minimum settlement tier floor.
    #[must_use]
    pub const fn deployment_minimum_tier(&self) -> SettlementTierIdentifier {
        self.deployment_minimum_tier
    }

    /// Returns the active local [`DeviceRole`].
    #[must_use]
    pub const fn device_role(&self) -> DeviceRole {
        self.device_role
    }

    /// Returns the active [`ChainNetworkProfileIdentifier`].
    #[must_use]
    pub const fn current_network_profile(&self) -> ChainNetworkProfileIdentifier {
        self.current_network_profile
    }

    /// Returns the active optional external [`WalletIdentifier`].
    #[must_use]
    pub const fn current_external_wallet(&self) -> Option<WalletIdentifier> {
        self.current_external_wallet
    }

    /// Borrows the active [`ValidatedPublisherIssuancePolicy`].
    #[must_use]
    pub const fn current_publisher_issuance_policy(&self) -> &ValidatedPublisherIssuancePolicy {
        &self.current_publisher_issuance_policy
    }

    /// Returns whether `PCN-CACHE-ONLY-MODE` is currently active.
    #[must_use]
    pub const fn current_cache_only_mode(&self) -> bool {
        self.current_cache_only_mode
    }

    /// Returns whether automatic grant requests are currently active.
    #[must_use]
    pub const fn current_automatic_grant_requests(&self) -> bool {
        self.current_automatic_grant_requests
    }

    /// Returns whether ciphertext prefetching pending grants is currently active.
    #[must_use]
    pub const fn current_prefetch_ciphertext(&self) -> bool {
        self.current_prefetch_ciphertext
    }

    /// Returns whether First Finder bootstrap is currently permitted.
    #[must_use]
    pub const fn current_first_finder_bootstrap(&self) -> bool {
        self.current_first_finder_bootstrap
    }

    /// Returns the active [`FirewallPortMappingPolicy`].
    #[must_use]
    pub const fn current_port_mapping_policy(&self) -> FirewallPortMappingPolicy {
        self.current_port_mapping_policy
    }

    /// Returns the active [`InstrumentationLevelIdentifier`].
    #[must_use]
    pub const fn current_instrumentation_level(&self) -> InstrumentationLevelIdentifier {
        self.current_instrumentation_level
    }

    /// Returns the active [`TraceExportTargetIdentifier`].
    #[must_use]
    pub const fn current_trace_export_target(&self) -> TraceExportTargetIdentifier {
        self.current_trace_export_target
    }

    /// Returns the active [`SeedHostIdentifier`].
    #[must_use]
    pub const fn current_seed_host_member(&self) -> SeedHostIdentifier {
        self.current_seed_host_member
    }

    /// Returns whether an external `rqbit` HTTP endpoint is currently configured.
    #[must_use]
    pub const fn current_rqbit_endpoint_present(&self) -> bool {
        self.current_rqbit_endpoint_present
    }

    /// Borrows the active pairwise-distinct [`ValidatedStoreRootSet`].
    #[must_use]
    pub const fn current_store_roots(&self) -> &ValidatedStoreRootSet {
        &self.current_store_roots
    }

    /// Delegates to `current_store_roots.path_syntax()`.
    #[must_use]
    pub const fn path_syntax(&self) -> PathSyntaxKind {
        self.current_store_roots.path_syntax()
    }

    /// Returns the optional [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> Option<StageIdempotencyKey> {
        self.stage_idempotency_key
    }

    /// Returns the optional [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> Option<FencingToken> {
        self.fencing_token
    }
}
