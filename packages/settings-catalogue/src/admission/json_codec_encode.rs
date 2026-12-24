//! Canonical secret-free JSON projection for [`SettingValue::to_json_value`] and [`AdmittedSettingsSnapshot::to_json_entries`] in [`super`].

use cas_port::declaration::{CasQuotaFormDescriptor, CasQuotaMode};
use chain_port::ledger_views::BaseCatalogPricingPolicy;
use protocol_products::deployment_identity::PaymentAssetIdView;
use seed_host_port::declaration::SeedHostQuotaMode;
use serde_json::{Map, Value, json};

use crate::declaration::{BandwidthLimitDescriptor, IdleCpuLimitDescriptor};

use super::interface_mutation::AdmittedSettingsSnapshot;
use super::interface_values_paths::{ValidatedFirewallPortSelection, ValidatedServiceEndpointUrl};
use super::interface_values_policies::{
    DecodedPrincipalBytes, SettingValue, ValidatedNetworkContractBinding,
    ValidatedPricedPaymentBinding, ValidatedPublisherIssuancePolicy,
    ValidatedPublisherIssuanceSpec,
};

pub(super) const DISCLOSURE_REPLAY_ACTION_TAG: &str = "disclosure_replay_action";
pub(super) const RESERVED_UNAVAILABLE_CONSENT_TAG: &str = "reserved_unavailable_consent";

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        out.push(char::from(HEX[hi]));
        out.push(char::from(HEX[lo]));
    }
    out
}

fn encode_decoded_principal(bytes: DecodedPrincipalBytes) -> Value {
    match bytes {
        DecodedPrincipalBytes::EvmBytes20(raw) => Value::String(encode_lower_hex(&raw)),
        DecodedPrincipalBytes::ProtocolBytes64(raw) => Value::String(encode_lower_hex(&raw)),
    }
}

fn encode_network_binding(binding: &ValidatedNetworkContractBinding) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "network_profile".to_owned(),
        Value::String(binding.network_profile().name().to_owned()),
    );
    obj.insert(
        "registry_contract".to_owned(),
        encode_decoded_principal(binding.registry_contract_bytes),
    );
    obj.insert(
        "entitlement_contract".to_owned(),
        encode_decoded_principal(binding.entitlement_contract_bytes),
    );
    obj.insert(
        "b_freeze_snapshot_root".to_owned(),
        match binding.b_freeze_snapshot_root() {
            Some(root) => Value::String(encode_lower_hex(root)),
            None => Value::Null,
        },
    );
    Value::Object(obj)
}

fn encode_priced_payment_binding(payment: &ValidatedPricedPaymentBinding) -> Value {
    let asset_json = match &payment.payment_asset_view {
        PaymentAssetIdView::Digest(digest) => json!({
            "form": "digest",
            "asset_id": encode_lower_hex(&digest.asset_id),
        }),
        PaymentAssetIdView::Caip19Native(view) => json!({
            "form": "caip19_native",
            "asset_id": encode_lower_hex(&view.asset_id),
            "caip19_asset_type": view.caip19_asset_type,
        }),
        PaymentAssetIdView::Caip19ContractAsset(view) => json!({
            "form": "caip19_contract_asset",
            "asset_id": encode_lower_hex(&view.asset_id),
            "caip19_asset_type": view.caip19_asset_type,
        }),
    };
    json!({
        "payment_member": payment.payment_member().name(),
        "payment_asset": asset_json,
        "price_minor_units": payment.price().minor_units().to_string(),
        "funding_mode": payment.funding_mode().name(),
    })
}

fn encode_publisher_issuance_policy(policy: &ValidatedPublisherIssuancePolicy) -> Value {
    match policy.spec() {
        ValidatedPublisherIssuanceSpec::NotAvailableForSale => json!({
            "kind": "not_available_for_sale",
        }),
        ValidatedPublisherIssuanceSpec::BaseZeroPricePublic {
            require_per_request_approval,
        } => json!({
            "kind": "base_zero_price_public",
            "base_pricing_policy": BaseCatalogPricingPolicy::PublicPlaintextZeroPrice.name(),
            "require_per_request_approval": require_per_request_approval,
        }),
        ValidatedPublisherIssuanceSpec::BaseProjectDogfoodFlowProof {
            payment,
            require_per_request_approval,
        } => json!({
            "kind": "base_project_dogfood_flow_proof",
            "base_pricing_policy": BaseCatalogPricingPolicy::ProjectDogfoodFlowProof.name(),
            "payment": encode_priced_payment_binding(payment),
            "require_per_request_approval": require_per_request_approval,
        }),
        ValidatedPublisherIssuanceSpec::ChainPqFree {
            disclosure,
            require_per_request_approval,
        } => json!({
            "kind": "chain_pq_free",
            "disclosure": disclosure.name(),
            "require_per_request_approval": require_per_request_approval,
        }),
        ValidatedPublisherIssuanceSpec::ChainPqPriced {
            disclosure,
            payment,
            require_per_request_approval,
        } => json!({
            "kind": "chain_pq_priced",
            "disclosure": disclosure.name(),
            "payment": encode_priced_payment_binding(payment),
            "require_per_request_approval": require_per_request_approval,
        }),
    }
}

impl SettingValue {
    /// Projects all `49` closed variants deterministically into a canonical secret-free `serde_json::Value` lossless under [`SettingValue::try_new`] (`ST-03`, `ST-08`).
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        match self {
            Self::StoreRootPath(path) => json!({
                "path_syntax": path.path_syntax().name(),
                "path": path.raw_path(),
            }),
            Self::CasQuota(descriptor) => match descriptor {
                CasQuotaFormDescriptor::UnboundedRetention => json!({
                    "mode": CasQuotaMode::UnboundedRetention.name(),
                }),
                CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => json!({
                    "mode": CasQuotaMode::BoundedBytes.name(),
                    "max_retained_bytes": max_retained_bytes.get(),
                }),
            },
            Self::SeedHostQuota(quota) => match quota.mode() {
                SeedHostQuotaMode::Unbounded => json!({
                    "mode": SeedHostQuotaMode::Unbounded.name(),
                }),
                SeedHostQuotaMode::BoundedBytes => json!({
                    "mode": SeedHostQuotaMode::BoundedBytes.name(),
                    "max_bytes": quota.max_bytes(),
                }),
            },
            Self::BooleanToggle(flag) => Value::Bool(*flag),
            Self::VoluntaryHoldingPolicy(policy) => Value::String(policy.name().to_owned()),
            Self::ChainNetworkProfile(profile) => Value::String(profile.name().to_owned()),
            Self::RpcEndpointList(list) => Value::Array(
                list.endpoints()
                    .iter()
                    .map(|url| Value::String(url.as_str().to_owned()))
                    .collect(),
            ),
            Self::EndpointUrl(url) => Value::String(url.as_str().to_owned()),
            Self::NetworkContractBindings(bindings) => Value::Array(
                bindings
                    .bindings()
                    .values()
                    .map(encode_network_binding)
                    .collect(),
            ),
            Self::OptionalSettlementTier(tier) => match tier {
                Some(inner) => Value::String(inner.name().to_owned()),
                None => Value::Null,
            },
            Self::HedgedResolutionTiming(cfg) => json!({
                "stage_delay_millis": cfg.stage_delay_millis(),
                "source_deadline_millis": cfg.source_deadline_millis(),
                "stage_five_grant_wait_millis": cfg.stage_five_grant_wait_millis(),
            }),
            Self::LoopbackPort(port) => Value::from(port.get()),
            Self::RedirectScope(scope) => Value::String(scope.name().to_owned()),
            Self::RedirectMemberSet(members) => Value::Array(
                members
                    .iter()
                    .map(|m| Value::String(m.name().to_owned()))
                    .collect(),
            ),
            Self::CanonicalRegistryHost(host) => Value::String(host.as_str().to_owned()),
            Self::BandwidthLimit(descriptor) => match descriptor {
                BandwidthLimitDescriptor::Unlimited => json!({
                    "mode": descriptor.mode().name(),
                }),
                BandwidthLimitDescriptor::BoundedBytesPerSecond {
                    max_bytes_per_second,
                } => json!({
                    "mode": descriptor.mode().name(),
                    "max_bytes_per_second": max_bytes_per_second.get(),
                }),
            },
            Self::IdleCpuLimit(descriptor) => match descriptor {
                IdleCpuLimitDescriptor::Unlimited => json!({
                    "mode": descriptor.mode().name(),
                }),
                IdleCpuLimitDescriptor::BoundedPercent { max_percent } => json!({
                    "mode": descriptor.mode().name(),
                    "max_percent": max_percent.get(),
                }),
            },
            Self::ScheduleWindowList(list) => Value::Array(
                list.windows()
                    .iter()
                    .map(|w| {
                        json!({
                            "start_minute_of_day": w.start_minute_of_day(),
                            "end_minute_of_day": w.end_minute_of_day(),
                        })
                    })
                    .collect(),
            ),
            Self::FirewallPortSelection(sel) => match sel {
                ValidatedFirewallPortSelection::Random => json!({
                    "mode": sel.mode().name(),
                }),
                ValidatedFirewallPortSelection::ExplicitPort { port } => json!({
                    "mode": sel.mode().name(),
                    "port": port.get(),
                }),
                ValidatedFirewallPortSelection::ExplicitRange { range } => json!({
                    "mode": sel.mode().name(),
                    "start_port": range.start_port().get(),
                    "end_port": range.end_port().get(),
                }),
            },
            Self::FirewallInterfaceScope(scope) => Value::String(scope.name().to_owned()),
            Self::FirewallPortMappingPolicy(policy) => Value::String(policy.name().to_owned()),
            Self::FirewallConsentPolicy(policy) => Value::String(policy.name().to_owned()),
            Self::SeedHostMember(member) => Value::String(member.name().to_owned()),
            Self::OptionalEndpointUrl(url) => match url {
                Some(inner) => Value::String(ValidatedServiceEndpointUrl::as_str(inner).to_owned()),
                None => Value::Null,
            },
            Self::ObjectSeedingDirective(policy) => {
                let mut overrides_map = Map::new();
                for (root, entry) in policy.overrides() {
                    overrides_map.insert(
                        encode_lower_hex(root),
                        json!({
                            "holding_kind": entry.holding_kind().name(),
                            "directive": entry.directive().name(),
                        }),
                    );
                }
                json!({
                    "default_directive": policy.default_directive().name(),
                    "overrides": Value::Object(overrides_map),
                })
            }
            Self::TransportMemberSet(members) => Value::Array(
                members
                    .iter()
                    .map(|m| Value::String(m.name().to_owned()))
                    .collect(),
            ),
            Self::DiscoveryMemberSet(members) => Value::Array(
                members
                    .iter()
                    .map(|m| Value::String(m.name().to_owned()))
                    .collect(),
            ),
            Self::TrackerUrlList(list) => Value::Array(
                list.urls()
                    .iter()
                    .map(|url| Value::String(url.as_str().to_owned()))
                    .collect(),
            ),
            Self::PeerConnectionLimits(cfg) => json!({
                "max_global_peers": cfg.max_global_peers(),
                "max_peers_per_swarm": cfg.max_peers_per_swarm(),
            }),
            Self::CustodyMember(member) => Value::String(member.name().to_owned()),
            Self::DeviceRole(role) => Value::String(role.name().to_owned()),
            Self::DevicePairingPolicy(policy) => json!({
                "pairing_stage": policy.pairing_stage().name(),
                "kem_suite": policy.kem_suite().name(),
                "commit_reveal_form": policy.commit_reveal_form().name(),
                "sas_confirmation_form": policy.sas_confirmation_form().name(),
            }),
            Self::OptionalWalletMember(wallet) => match wallet {
                Some(inner) => Value::String(inner.name().to_owned()),
                None => Value::Null,
            },
            Self::CustodyRecoveryMode(mode) => Value::String(mode.name().to_owned()),
            Self::PublisherIssuancePolicy(policy) => encode_publisher_issuance_policy(policy),
            Self::PublisherProofPreference(pref) => Value::String(pref.name().to_owned()),
            Self::InstrumentationLevel(level) => Value::String(level.name().to_owned()),
            Self::DisclosureReplayAction => Value::String(DISCLOSURE_REPLAY_ACTION_TAG.to_owned()),
            Self::UpdateChannel(channel) => Value::String(channel.name().to_owned()),
            Self::ArtifactVerifierMemberSet(members) => Value::Array(
                members
                    .iter()
                    .map(|m| Value::String(m.name().to_owned()))
                    .collect(),
            ),
            Self::ReservedUnavailableConsent => {
                Value::String(RESERVED_UNAVAILABLE_CONSENT_TAG.to_owned())
            }
            Self::LogLevel(level) => Value::String(level.name().to_owned()),
            Self::TraceExportTarget(cfg) => json!({
                "target": cfg.target().name(),
                "tls_profile_form": cfg.tls_profile_form().map(protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor::name),
                "endpoint": cfg.endpoint().map(super::interface_values_paths::ValidatedHttpsEndpointUrl::as_str),
            }),
            Self::MetricsRetention(hours) => Value::from(hours.hours()),
            Self::WorkerPoolSizes(cfg) => json!({
                "attempt_workers": cfg.attempt_workers(),
                "decryption_workers": cfg.decryption_workers(),
                "max_concurrent_jobs": cfg.max_concurrent_jobs(),
            }),
            Self::JobConcurrency(jobs) => Value::from(jobs.max_concurrent_jobs()),
            Self::PreParseIntakeBounds(cfg) => json!({
                "settings_document_max_bytes": cfg.settings_document_max_bytes(),
                "ipc_frame_max_bytes": cfg.ipc_frame_max_bytes(),
                "loopback_request_max_bytes": cfg.loopback_request_max_bytes(),
            }),
            Self::AdapterDeadlinesAndRetries(cfg) => json!({
                "adapter_deadline_millis": cfg.adapter_deadline_millis(),
                "max_retry_attempts": cfg.max_retry_attempts(),
                "retry_base_backoff_millis": cfg.retry_base_backoff_millis(),
                "shutdown_drain_deadline_millis": cfg.shutdown_drain_deadline_millis(),
            }),
            Self::IpcEndpointConfig(cfg) => json!({
                "ipc_member": cfg.ipc_member().name(),
                "endpoint_label": cfg.endpoint_label().as_str(),
                "presence_surfaces": cfg
                    .presence_surfaces()
                    .iter()
                    .map(|s| Value::String(s.name().to_owned()))
                    .collect::<Vec<Value>>(),
            }),
        }
    }
}

impl AdmittedSettingsSnapshot {
    /// Projects every `(setting, value)` entry in strictly ascending `SettingIdentifier` order into canonical secret-free `{"key", "value"}` JSON objects (`ST-03`, `ST-08`).
    #[must_use]
    pub fn to_json_entries(&self) -> Vec<Value> {
        self.entries
            .iter()
            .map(|(setting, value)| {
                json!({
                    "key": setting.name(),
                    "value": value.to_json_value(),
                })
            })
            .collect()
    }
}
