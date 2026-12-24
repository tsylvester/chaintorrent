//! Implementations for `LC-03` publisher issuance policies, `XA-11` trace export configs, metrics retention, job concurrency, IPC endpoint configs, and `SettingValue::value_domain` in [`super`].

use std::collections::BTreeSet;

use chain_port::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};
use ipc_port::declaration::{IpcEndpointLabel, IpcIdentifier, IpcPresenceConfirmationSurface};
use payment_port::declaration::{CheckedPaymentAmount, PaymentFundingMode, PaymentIdentifier};
use protocol_products::deployment_identity::{PaymentAssetId, PaymentAssetIdReceiptParams};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    ForbiddenSettingKind, MAX_JOB_CONCURRENCY, MAX_METRICS_RETENTION_HOURS, MIN_JOB_CONCURRENCY,
    MIN_METRICS_RETENTION_HOURS, SettingIdentifier, SettingValueDomainKind, SettingsBoundFieldKind,
    TraceExportTargetIdentifier,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsConstraintViolationKind,
    SettingsLocalRefusalCause,
};

use super::interface_identifiers::{
    PublisherCatalogDisclosureKind, ValidatedIpcEndpointConfigReturn,
    ValidatedJobConcurrencyReturn, ValidatedMetricsRetentionHoursReturn,
    ValidatedPricedPaymentBindingReturn, ValidatedPublisherIssuancePolicyReturn,
    ValidatedTraceExportConfigReturn,
};
use super::interface_values_paths::ValidatedHttpsEndpointUrl;
use super::interface_values_policies::{
    JobConcurrencyFromWorkerPoolParams, MetricsRetentionPresetParams, SettingValue,
    ValidatedIpcEndpointConfig, ValidatedIpcEndpointConfigConstructorParams,
    ValidatedIpcEndpointConfigParams, ValidatedJobConcurrency,
    ValidatedJobConcurrencyConstructorParams, ValidatedMetricsRetentionHours,
    ValidatedMetricsRetentionHoursConstructorParams, ValidatedPricedPaymentBinding,
    ValidatedPricedPaymentBindingConstructorParams, ValidatedPublisherIssuancePolicy,
    ValidatedPublisherIssuancePolicyConstructorParams, ValidatedPublisherIssuanceSpec,
    ValidatedPublisherIssuanceSpecParams, ValidatedTraceExportConfig,
    ValidatedTraceExportConfigConstructorParams, ValidatedTraceExportConfigSpecParams,
    ValidatedTraceExportSpec,
};
use super::values_paths::setting_failure_context;

pub(super) fn constraint_error(
    setting: SettingIdentifier,
    violation: SettingsConstraintViolationKind,
    expected_domain: Option<SettingValueDomainKind>,
    bound_field: Option<SettingsBoundFieldKind>,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::ConstraintViolation {
            setting,
            violation,
            expected_domain,
            bound_field,
        },
        context: setting_failure_context(setting),
        unconsumed_single_use_input: None,
    })
}

impl ValidatedPricedPaymentBinding {
    /// Admits a buyer-funded nonzero payment binding aligned with `payment_member.expected_payment_asset_form()` (`LC-03`, `ST-03`).
    pub fn try_new(
        params: ValidatedPricedPaymentBindingConstructorParams,
    ) -> ValidatedPricedPaymentBindingReturn {
        let expected_form = params.payment_member.expected_payment_asset_form();
        if params.payment_asset_id.form_descriptor() != expected_form
            || !params.funding_mode.is_admitted_for_nonzero_payment()
        {
            return Err(ValidatedPublisherIssuancePolicy::incompatible_error());
        }
        let Ok(payment_asset_view) =
            params
                .payment_asset_id
                .decode_receipt(PaymentAssetIdReceiptParams {
                    accepted_form: expected_form,
                })
        else {
            return Err(ValidatedPublisherIssuancePolicy::incompatible_error());
        };
        Ok(Self {
            payment_member: params.payment_member,
            payment_asset_id: params.payment_asset_id,
            payment_asset_view,
            price: params.price,
            funding_mode: params.funding_mode,
        })
    }

    /// Returns the selected [`PaymentIdentifier`].
    #[must_use]
    pub const fn payment_member(&self) -> PaymentIdentifier {
        self.payment_member
    }

    /// Borrows the validated [`PaymentAssetId`].
    #[must_use]
    pub const fn payment_asset_id(&self) -> &PaymentAssetId {
        &self.payment_asset_id
    }

    /// Returns the strictly positive [`CheckedPaymentAmount`].
    #[must_use]
    pub const fn price(&self) -> CheckedPaymentAmount {
        self.price
    }

    /// Returns the admitted [`PaymentFundingMode`].
    #[must_use]
    pub const fn funding_mode(&self) -> PaymentFundingMode {
        self.funding_mode
    }
}

impl ValidatedPublisherIssuancePolicy {
    fn incompatible_error() -> SettingsCatalogueError {
        constraint_error(
            SettingIdentifier::PublisherIssuancePolicy,
            SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
            Some(SettingValueDomainKind::PublisherIssuancePolicy),
            None,
        )
    }

    /// Admits a publisher issuance policy, refusing confidential paid catalogs on `Base` unconditionally as `ForbiddenSetting` (`LC-03`, `ST-08`).
    pub fn try_new(
        params: ValidatedPublisherIssuancePolicyConstructorParams,
    ) -> ValidatedPublisherIssuancePolicyReturn {
        if !params.available_for_sale {
            if params.payment.is_some() || params.base_pricing_policy.is_some() {
                return Err(Self::incompatible_error());
            }
            return Ok(Self {
                spec: ValidatedPublisherIssuanceSpec::NotAvailableForSale,
            });
        }
        if params.target_chain == ChainIdentifier::Base
            && !params.disclosure.is_public_plaintext()
            && params.payment.is_some()
        {
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::ForbiddenSetting {
                        kind: ForbiddenSettingKind::PublishConfidentialPaidCatalogOnBase,
                    },
                    context: setting_failure_context(SettingIdentifier::PublisherIssuancePolicy),
                    unconsumed_single_use_input: None,
                },
            ));
        }
        let disclosure_mode = match params.disclosure {
            PublisherCatalogDisclosureKind::PublicPlaintext => PlaintextRootDisclosureMode::Public,
            PublisherCatalogDisclosureKind::ConfidentialEncrypted => {
                PlaintextRootDisclosureMode::Keyed
            }
        };
        let is_priced = params.payment.is_some();
        if !params.target_chain.admits_base_catalog_pricing(
            params.base_pricing_policy,
            is_priced,
            disclosure_mode,
        ) {
            return Err(Self::incompatible_error());
        }
        let spec = match (params.target_chain, params.payment) {
            (ChainIdentifier::Base, None) => {
                if params.base_pricing_policy
                    != Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)
                {
                    return Err(Self::incompatible_error());
                }
                ValidatedPublisherIssuanceSpec::BaseZeroPricePublic {
                    require_per_request_approval: params.require_per_request_approval,
                }
            }
            (ChainIdentifier::Base, Some(payment)) => {
                if params.base_pricing_policy
                    != Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof)
                {
                    return Err(Self::incompatible_error());
                }
                ValidatedPublisherIssuanceSpec::BaseProjectDogfoodFlowProof {
                    payment,
                    require_per_request_approval: params.require_per_request_approval,
                }
            }
            (ChainIdentifier::ChainPq, None) => ValidatedPublisherIssuanceSpec::ChainPqFree {
                disclosure: params.disclosure,
                require_per_request_approval: params.require_per_request_approval,
            },
            (ChainIdentifier::ChainPq, Some(payment)) => {
                ValidatedPublisherIssuanceSpec::ChainPqPriced {
                    disclosure: params.disclosure,
                    payment,
                    require_per_request_approval: params.require_per_request_approval,
                }
            }
        };
        Ok(Self { spec })
    }

    /// Infallibly wraps a closed [`ValidatedPublisherIssuanceSpec`].
    #[must_use]
    pub fn from_validated(params: ValidatedPublisherIssuanceSpecParams) -> Self {
        Self { spec: params.spec }
    }

    /// Borrows the closed validated issuance specification.
    #[must_use]
    pub const fn spec(&self) -> &ValidatedPublisherIssuanceSpec {
        &self.spec
    }

    /// Returns `true` when this policy offers packages for sale.
    #[must_use]
    pub const fn is_available_for_sale(&self) -> bool {
        match self.spec {
            ValidatedPublisherIssuanceSpec::NotAvailableForSale => false,
            ValidatedPublisherIssuanceSpec::BaseZeroPricePublic { .. }
            | ValidatedPublisherIssuanceSpec::BaseProjectDogfoodFlowProof { .. }
            | ValidatedPublisherIssuanceSpec::ChainPqFree { .. }
            | ValidatedPublisherIssuanceSpec::ChainPqPriced { .. } => true,
        }
    }

    /// Returns `true` when this policy is compatible with `chain`.
    #[must_use]
    pub const fn admits_chain(&self, chain: ChainIdentifier) -> bool {
        match (&self.spec, chain) {
            (ValidatedPublisherIssuanceSpec::NotAvailableForSale, _) => true,
            (
                ValidatedPublisherIssuanceSpec::BaseZeroPricePublic { .. }
                | ValidatedPublisherIssuanceSpec::BaseProjectDogfoodFlowProof { .. },
                ChainIdentifier::Base,
            ) => true,
            (
                ValidatedPublisherIssuanceSpec::ChainPqFree { .. }
                | ValidatedPublisherIssuanceSpec::ChainPqPriced { .. },
                ChainIdentifier::ChainPq,
            ) => true,
            (
                ValidatedPublisherIssuanceSpec::BaseZeroPricePublic { .. }
                | ValidatedPublisherIssuanceSpec::BaseProjectDogfoodFlowProof { .. },
                ChainIdentifier::ChainPq,
            )
            | (
                ValidatedPublisherIssuanceSpec::ChainPqFree { .. }
                | ValidatedPublisherIssuanceSpec::ChainPqPriced { .. },
                ChainIdentifier::Base,
            ) => false,
        }
    }
}

impl ValidatedTraceExportConfig {
    /// Admits an `XA-11` trace export config requiring `0-RTT`-rejecting TLS 1.3 and HTTPS endpoint iff export is active (`XA-11`, `ST-03`).
    pub fn try_new(
        params: ValidatedTraceExportConfigConstructorParams,
    ) -> ValidatedTraceExportConfigReturn {
        if !params
            .target
            .admits_tls_profile_form(params.tls_profile_form)
            || params.endpoint.is_some() != params.target.requires_zero_rtt_rejecting_tls13()
        {
            return Err(constraint_error(
                SettingIdentifier::DiagnosticsTraceExportTarget,
                SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                Some(SettingValueDomainKind::TraceExportTarget),
                None,
            ));
        }
        Ok(Self {
            target: params.target,
            tls_profile_form: params.tls_profile_form,
            endpoint: params.endpoint,
        })
    }

    /// Infallibly constructs an `XA-11`-compliant trace export configuration from [`ValidatedTraceExportSpec`].
    #[must_use]
    pub fn from_validated(params: ValidatedTraceExportConfigSpecParams) -> Self {
        match params.spec {
            ValidatedTraceExportSpec::Disabled => Self {
                target: TraceExportTargetIdentifier::None,
                tls_profile_form: None,
                endpoint: None,
            },
            ValidatedTraceExportSpec::Enabled {
                target,
                tls_profile_form,
                endpoint,
            } => Self {
                target: target.into_trace_export_target(),
                tls_profile_form: Some(tls_profile_form),
                endpoint: Some(endpoint),
            },
        }
    }

    /// Returns the configured [`TraceExportTargetIdentifier`].
    #[must_use]
    pub const fn target(&self) -> TraceExportTargetIdentifier {
        self.target
    }

    /// Returns the optional `XA-11` [`TlsProfileDescriptorFormDescriptor`].
    #[must_use]
    pub const fn tls_profile_form(&self) -> Option<TlsProfileDescriptorFormDescriptor> {
        self.tls_profile_form
    }

    /// Borrows the optional validated remote HTTPS collector endpoint URL.
    #[must_use]
    pub const fn endpoint(&self) -> Option<&ValidatedHttpsEndpointUrl> {
        self.endpoint.as_ref()
    }
}

impl ValidatedMetricsRetentionHours {
    /// Admits a metrics retention window in `1..=8_760` hours (`ST-03`).
    pub fn try_new(
        params: ValidatedMetricsRetentionHoursConstructorParams,
    ) -> ValidatedMetricsRetentionHoursReturn {
        if params.hours < MIN_METRICS_RETENTION_HOURS || params.hours > MAX_METRICS_RETENTION_HOURS
        {
            return Err(constraint_error(
                SettingIdentifier::DiagnosticsMetricsRetention,
                SettingsConstraintViolationKind::OutOfBounds,
                Some(SettingValueDomainKind::MetricsRetention),
                Some(SettingsBoundFieldKind::MetricsRetentionHours),
            ));
        }
        Ok(Self {
            hours: params.hours,
        })
    }

    /// Infallibly constructs a retention window from [`super::MetricsRetentionPreset`].
    #[must_use]
    pub const fn from_preset(params: MetricsRetentionPresetParams) -> Self {
        Self {
            hours: params.preset.hours(),
        }
    }

    /// Returns the validated retention window in hours (`1..=8_760`).
    #[must_use]
    pub const fn hours(self) -> u32 {
        self.hours
    }
}

impl ValidatedJobConcurrency {
    /// Admits a maximum concurrent daemon job limit in `1..=128` (`ST-03`).
    pub fn try_new(
        params: ValidatedJobConcurrencyConstructorParams,
    ) -> ValidatedJobConcurrencyReturn {
        if params.max_concurrent_jobs < MIN_JOB_CONCURRENCY
            || params.max_concurrent_jobs > MAX_JOB_CONCURRENCY
        {
            return Err(constraint_error(
                SettingIdentifier::AdvancedJobConcurrency,
                SettingsConstraintViolationKind::OutOfBounds,
                Some(SettingValueDomainKind::JobConcurrency),
                Some(SettingsBoundFieldKind::MaxConcurrentJobs),
            ));
        }
        Ok(Self {
            max_concurrent_jobs: params.max_concurrent_jobs,
        })
    }

    /// Infallibly extracts the already-bounded job concurrency limit from [`crate::declaration::WorkerPoolSizesConfig`].
    #[must_use]
    pub const fn from_worker_pool_sizes(params: JobConcurrencyFromWorkerPoolParams) -> Self {
        Self {
            max_concurrent_jobs: params.worker_pool_sizes.max_concurrent_jobs(),
        }
    }

    /// Returns the validated concurrent daemon job limit (`1..=128`).
    #[must_use]
    pub const fn max_concurrent_jobs(self) -> u16 {
        self.max_concurrent_jobs
    }
}

impl ValidatedIpcEndpointConfig {
    /// Admits an IPC endpoint configuration carrying at least one daemon-owned `XA-02` presence confirmation surface (`XA-02`, `ST-03`).
    pub fn try_new(
        params: ValidatedIpcEndpointConfigConstructorParams,
    ) -> ValidatedIpcEndpointConfigReturn {
        if params.presence_surfaces.is_empty() {
            return Err(constraint_error(
                SettingIdentifier::AdvancedIpcEndpointPath,
                SettingsConstraintViolationKind::EmptyRequiredMemberSet,
                Some(SettingValueDomainKind::IpcEndpointConfig),
                None,
            ));
        }
        Ok(Self {
            ipc_member: params.ipc_member,
            endpoint_label: params.endpoint_label,
            presence_surfaces: params.presence_surfaces,
        })
    }

    /// Infallibly constructs an IPC endpoint config guaranteeing at least `primary_presence_surface`.
    #[must_use]
    pub fn from_validated(params: ValidatedIpcEndpointConfigParams) -> Self {
        let mut presence_surfaces = params.additional_presence_surfaces;
        presence_surfaces.insert(params.primary_presence_surface);
        Self {
            ipc_member: params.ipc_member,
            endpoint_label: params.endpoint_label,
            presence_surfaces,
        }
    }

    /// Returns the configured [`IpcIdentifier`].
    #[must_use]
    pub const fn ipc_member(&self) -> IpcIdentifier {
        self.ipc_member
    }

    /// Borrows the validated logical [`IpcEndpointLabel`].
    #[must_use]
    pub const fn endpoint_label(&self) -> &IpcEndpointLabel {
        &self.endpoint_label
    }

    /// Borrows the non-empty set of daemon-owned [`IpcPresenceConfirmationSurface`] values.
    #[must_use]
    pub const fn presence_surfaces(&self) -> &BTreeSet<IpcPresenceConfirmationSurface> {
        &self.presence_surfaces
    }
}

impl SettingValue {
    /// Bijectively projects all `49` closed [`SettingValue`] variants onto [`SettingValueDomainKind`].
    #[must_use]
    pub const fn value_domain(&self) -> SettingValueDomainKind {
        match self {
            Self::StoreRootPath(_) => SettingValueDomainKind::StoreRootPath,
            Self::CasQuota(_) => SettingValueDomainKind::CasQuota,
            Self::SeedHostQuota(_) => SettingValueDomainKind::SeedHostQuota,
            Self::BooleanToggle(_) => SettingValueDomainKind::BooleanToggle,
            Self::VoluntaryHoldingPolicy(_) => SettingValueDomainKind::VoluntaryHoldingPolicy,
            Self::ChainNetworkProfile(_) => SettingValueDomainKind::ChainNetworkProfile,
            Self::RpcEndpointList(_) => SettingValueDomainKind::RpcEndpointList,
            Self::EndpointUrl(_) => SettingValueDomainKind::EndpointUrl,
            Self::NetworkContractBindings(_) => SettingValueDomainKind::NetworkContractBindings,
            Self::OptionalSettlementTier(_) => SettingValueDomainKind::OptionalSettlementTier,
            Self::HedgedResolutionTiming(_) => SettingValueDomainKind::HedgedResolutionTiming,
            Self::LoopbackPort(_) => SettingValueDomainKind::LoopbackPort,
            Self::RedirectScope(_) => SettingValueDomainKind::RedirectScope,
            Self::RedirectMemberSet(_) => SettingValueDomainKind::RedirectMemberSet,
            Self::CanonicalRegistryHost(_) => SettingValueDomainKind::CanonicalRegistryHost,
            Self::BandwidthLimit(_) => SettingValueDomainKind::BandwidthLimit,
            Self::IdleCpuLimit(_) => SettingValueDomainKind::IdleCpuLimit,
            Self::ScheduleWindowList(_) => SettingValueDomainKind::ScheduleWindowList,
            Self::FirewallPortSelection(_) => SettingValueDomainKind::FirewallPortSelection,
            Self::FirewallInterfaceScope(_) => SettingValueDomainKind::FirewallInterfaceScope,
            Self::FirewallPortMappingPolicy(_) => SettingValueDomainKind::FirewallPortMappingPolicy,
            Self::FirewallConsentPolicy(_) => SettingValueDomainKind::FirewallConsentPolicy,
            Self::SeedHostMember(_) => SettingValueDomainKind::SeedHostMember,
            Self::OptionalEndpointUrl(_) => SettingValueDomainKind::OptionalEndpointUrl,
            Self::ObjectSeedingDirective(_) => SettingValueDomainKind::ObjectSeedingDirective,
            Self::TransportMemberSet(_) => SettingValueDomainKind::TransportMemberSet,
            Self::DiscoveryMemberSet(_) => SettingValueDomainKind::DiscoveryMemberSet,
            Self::TrackerUrlList(_) => SettingValueDomainKind::TrackerUrlList,
            Self::PeerConnectionLimits(_) => SettingValueDomainKind::PeerConnectionLimits,
            Self::CustodyMember(_) => SettingValueDomainKind::CustodyMember,
            Self::DeviceRole(_) => SettingValueDomainKind::DeviceRole,
            Self::DevicePairingPolicy(_) => SettingValueDomainKind::DevicePairingPolicy,
            Self::OptionalWalletMember(_) => SettingValueDomainKind::OptionalWalletMember,
            Self::CustodyRecoveryMode(_) => SettingValueDomainKind::CustodyRecoveryMode,
            Self::PublisherIssuancePolicy(_) => SettingValueDomainKind::PublisherIssuancePolicy,
            Self::PublisherProofPreference(_) => SettingValueDomainKind::PublisherProofPreference,
            Self::InstrumentationLevel(_) => SettingValueDomainKind::InstrumentationLevel,
            Self::DisclosureReplayAction => SettingValueDomainKind::DisclosureReplayAction,
            Self::UpdateChannel(_) => SettingValueDomainKind::UpdateChannel,
            Self::ArtifactVerifierMemberSet(_) => SettingValueDomainKind::ArtifactVerifierMemberSet,
            Self::ReservedUnavailableConsent => SettingValueDomainKind::ReservedUnavailableConsent,
            Self::LogLevel(_) => SettingValueDomainKind::LogLevel,
            Self::TraceExportTarget(_) => SettingValueDomainKind::TraceExportTarget,
            Self::MetricsRetention(_) => SettingValueDomainKind::MetricsRetention,
            Self::WorkerPoolSizes(_) => SettingValueDomainKind::WorkerPoolSizes,
            Self::JobConcurrency(_) => SettingValueDomainKind::JobConcurrency,
            Self::PreParseIntakeBounds(_) => SettingValueDomainKind::PreParseIntakeBounds,
            Self::AdapterDeadlinesAndRetries(_) => {
                SettingValueDomainKind::AdapterDeadlinesAndRetries
            }
            Self::IpcEndpointConfig(_) => SettingValueDomainKind::IpcEndpointConfig,
        }
    }
}
