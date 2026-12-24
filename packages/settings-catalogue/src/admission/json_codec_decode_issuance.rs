//! Untrusted JSON entry-value decoders for publisher issuance, trace export, and IPC endpoint domains in [`super`].

use std::collections::BTreeSet;

use chain_port::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};
use ipc_port::declaration::{
    IpcEndpointLabel, IpcEndpointLabelConstructorParams, IpcIdentifier,
    IpcPresenceConfirmationSurface,
};
use payment_port::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, PaymentFundingMode,
    PaymentIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, DigestBytes64PaymentAssetView,
    PaymentAssetId, PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor,
    PaymentAssetIdView, PaymentAssetKindIdentifier,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use serde_json::Value;

use crate::declaration::{SettingIdentifier, TraceExportTargetIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsConstraintViolationKind,
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
};

use super::interface_identifiers::PublisherCatalogDisclosureKind;
use super::interface_values_paths::{
    ValidatedHttpsEndpointUrl, ValidatedHttpsEndpointUrlConstructorParams,
};
use super::interface_values_policies::{
    SettingValue, ValidatedIpcEndpointConfig, ValidatedIpcEndpointConfigConstructorParams,
    ValidatedPricedPaymentBinding, ValidatedPricedPaymentBindingConstructorParams,
    ValidatedPublisherIssuancePolicy, ValidatedPublisherIssuancePolicyConstructorParams,
    ValidatedTraceExportConfig, ValidatedTraceExportConfigConstructorParams,
};
use super::json_codec_decode_policies::{
    check_object_keys, decode_fixed_lower_hex, parse_failure, req_bool, req_str,
};
use super::values_paths::setting_failure_context;

fn decode_priced_payment_binding(
    setting: SettingIdentifier,
    raw: &Value,
) -> Result<ValidatedPricedPaymentBinding, SettingsCatalogueError> {
    let map = check_object_keys(
        setting,
        raw,
        &[
            "payment_member",
            "payment_asset",
            "price_minor_units",
            "funding_mode",
        ],
    )?;
    let payment_member = PaymentIdentifier::try_from_name(req_str(setting, map, "payment_member")?)
        .map_err(|_| {
            parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            )
        })?;
    let asset_val = map.get("payment_asset").ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::MissingRequiredField,
        )
    })?;
    let asset_map = check_object_keys(
        setting,
        asset_val,
        &["form", "asset_id", "caip19_asset_type"],
    )?;
    let form_name = req_str(setting, asset_map, "form")?;
    let asset_id_bytes = decode_fixed_lower_hex::<BYTES64_IDENTIFIER_BYTES>(
        setting,
        req_str(setting, asset_map, "asset_id")?,
    )?;
    let (form_descriptor, view) = match form_name {
        "digest" => {
            if asset_map.contains_key("caip19_asset_type") {
                return Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            }
            (
                PaymentAssetIdFormDescriptor::Digest,
                PaymentAssetIdView::Digest(DigestBytes64PaymentAssetView {
                    asset_id: asset_id_bytes,
                }),
            )
        }
        "caip19_native" => (
            PaymentAssetIdFormDescriptor::Caip19Native,
            PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
                asset_kind: PaymentAssetKindIdentifier::Native,
                asset_id: asset_id_bytes,
                caip19_asset_type: req_str(setting, asset_map, "caip19_asset_type")?.to_owned(),
            }),
        ),
        "caip19_contract_asset" => (
            PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            PaymentAssetIdView::Caip19ContractAsset(Caip19PaymentAssetView {
                asset_kind: PaymentAssetKindIdentifier::ContractAsset,
                asset_id: asset_id_bytes,
                caip19_asset_type: req_str(setting, asset_map, "caip19_asset_type")?.to_owned(),
            }),
        ),
        _ => {
            return Err(parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            ));
        }
    };
    let payment_asset_id = PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(|_| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
        )
    })?;
    let price_str = req_str(setting, map, "price_minor_units")?;
    let minor_units = price_str.parse::<u128>().map_err(|_| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
        )
    })?;
    let price =
        CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams { minor_units })
            .map_err(|_| {
                SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::ConstraintViolation {
                        setting,
                        violation: SettingsConstraintViolationKind::OutOfBounds,
                        expected_domain: Some(setting.catalogue_entry().value_domain),
                        bound_field: None,
                    },
                    context: setting_failure_context(setting),
                    unconsumed_single_use_input: None,
                })
            })?;
    let funding_mode = PaymentFundingMode::try_from_name(req_str(setting, map, "funding_mode")?)
        .map_err(|_| {
            parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            )
        })?;
    ValidatedPricedPaymentBinding::try_new(ValidatedPricedPaymentBindingConstructorParams {
        payment_member,
        payment_asset_id,
        price,
        funding_mode,
    })
}

fn decode_disclosure_kind(
    setting: SettingIdentifier,
    raw: &str,
) -> Result<PublisherCatalogDisclosureKind, SettingsCatalogueError> {
    for variant in PublisherCatalogDisclosureKind::ALL {
        if raw == variant.name() {
            return Ok(variant);
        }
    }
    Err(parse_failure(
        setting,
        SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
    ))
}

pub(super) fn decode_publisher_issuance_policy(
    setting: SettingIdentifier,
    raw: &Value,
) -> Result<SettingValue, SettingsCatalogueError> {
    let map = check_object_keys(
        setting,
        raw,
        &[
            "kind",
            "base_pricing_policy",
            "disclosure",
            "payment",
            "require_per_request_approval",
        ],
    )?;
    let kind = req_str(setting, map, "kind")?;
    let params = match kind {
        "not_available_for_sale" => {
            if map.len() != 1 {
                return Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            }
            ValidatedPublisherIssuancePolicyConstructorParams {
                target_chain: ChainIdentifier::Base,
                available_for_sale: false,
                disclosure: PublisherCatalogDisclosureKind::PublicPlaintext,
                base_pricing_policy: None,
                payment: None,
                require_per_request_approval: false,
            }
        }
        "base_zero_price_public" => {
            if map.contains_key("disclosure") || map.contains_key("payment") {
                return Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            }
            let policy_name = req_str(setting, map, "base_pricing_policy")?;
            let base_policy =
                BaseCatalogPricingPolicy::try_from_name(policy_name).map_err(|_| {
                    parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                    )
                })?;
            ValidatedPublisherIssuancePolicyConstructorParams {
                target_chain: ChainIdentifier::Base,
                available_for_sale: true,
                disclosure: PublisherCatalogDisclosureKind::PublicPlaintext,
                base_pricing_policy: Some(base_policy),
                payment: None,
                require_per_request_approval: req_bool(
                    setting,
                    map,
                    "require_per_request_approval",
                )?,
            }
        }
        "base_project_dogfood_flow_proof" => {
            if let Some(disc_val) = map.get("disclosure") {
                if disc_val.as_str()
                    == Some(PublisherCatalogDisclosureKind::ConfidentialEncrypted.name())
                {
                    return Err(SettingsCatalogueError::from_local_refusal(
                        LocalRefusalSettingsErrorParams {
                            cause: SettingsLocalRefusalCause::ForbiddenSetting {
                                kind: crate::declaration::ForbiddenSettingKind::PublishConfidentialPaidCatalogOnBase,
                            },
                            context: setting_failure_context(setting),
                            unconsumed_single_use_input: None,
                        },
                    ));
                }
                return Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            }
            let policy_name = req_str(setting, map, "base_pricing_policy")?;
            let base_policy =
                BaseCatalogPricingPolicy::try_from_name(policy_name).map_err(|_| {
                    parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                    )
                })?;
            let payment_val = map.get("payment").ok_or_else(|| {
                parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::MissingRequiredField,
                )
            })?;
            let payment = decode_priced_payment_binding(setting, payment_val)?;
            ValidatedPublisherIssuancePolicyConstructorParams {
                target_chain: ChainIdentifier::Base,
                available_for_sale: true,
                disclosure: PublisherCatalogDisclosureKind::PublicPlaintext,
                base_pricing_policy: Some(base_policy),
                payment: Some(payment),
                require_per_request_approval: req_bool(
                    setting,
                    map,
                    "require_per_request_approval",
                )?,
            }
        }
        "chain_pq_free" => {
            if map.contains_key("base_pricing_policy") || map.contains_key("payment") {
                return Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            }
            ValidatedPublisherIssuancePolicyConstructorParams {
                target_chain: ChainIdentifier::ChainPq,
                available_for_sale: true,
                disclosure: decode_disclosure_kind(setting, req_str(setting, map, "disclosure")?)?,
                base_pricing_policy: None,
                payment: None,
                require_per_request_approval: req_bool(
                    setting,
                    map,
                    "require_per_request_approval",
                )?,
            }
        }
        "chain_pq_priced" => {
            if map.contains_key("base_pricing_policy") {
                return Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            }
            let payment_val = map.get("payment").ok_or_else(|| {
                parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::MissingRequiredField,
                )
            })?;
            let payment = decode_priced_payment_binding(setting, payment_val)?;
            ValidatedPublisherIssuancePolicyConstructorParams {
                target_chain: ChainIdentifier::ChainPq,
                available_for_sale: true,
                disclosure: decode_disclosure_kind(setting, req_str(setting, map, "disclosure")?)?,
                base_pricing_policy: None,
                payment: Some(payment),
                require_per_request_approval: req_bool(
                    setting,
                    map,
                    "require_per_request_approval",
                )?,
            }
        }
        _ => {
            return Err(parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            ));
        }
    };
    let validated = ValidatedPublisherIssuancePolicy::try_new(params)?;
    Ok(SettingValue::PublisherIssuancePolicy(validated))
}

pub(super) fn decode_trace_export_config(
    setting: SettingIdentifier,
    raw: &Value,
) -> Result<SettingValue, SettingsCatalogueError> {
    let map = check_object_keys(setting, raw, &["target", "tls_profile_form", "endpoint"])?;
    let target = TraceExportTargetIdentifier::try_from_name(req_str(setting, map, "target")?)
        .map_err(|_| {
            parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            )
        })?;
    let tls_profile_form = match map.get("tls_profile_form") {
        Some(Value::Null) | None => None,
        Some(Value::String(s)) => Some(
            TlsProfileDescriptorFormDescriptor::try_from_name(s).map_err(|_| {
                parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                )
            })?,
        ),
        Some(Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
            return Err(parse_failure(
                setting,
                SettingsDocumentParseFailureKind::UnexpectedFieldType,
            ));
        }
    };
    let endpoint = match map.get("endpoint") {
        Some(Value::Null) | None => None,
        Some(Value::String(s)) => Some(ValidatedHttpsEndpointUrl::try_new(
            ValidatedHttpsEndpointUrlConstructorParams {
                setting,
                raw_url: s.clone(),
            },
        )?),
        Some(Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
            return Err(parse_failure(
                setting,
                SettingsDocumentParseFailureKind::UnexpectedFieldType,
            ));
        }
    };
    let validated =
        ValidatedTraceExportConfig::try_new(ValidatedTraceExportConfigConstructorParams {
            target,
            tls_profile_form,
            endpoint,
        })?;
    Ok(SettingValue::TraceExportTarget(validated))
}

pub(super) fn decode_ipc_endpoint_config(
    setting: SettingIdentifier,
    raw: &Value,
) -> Result<SettingValue, SettingsCatalogueError> {
    let map = check_object_keys(
        setting,
        raw,
        &["ipc_member", "endpoint_label", "presence_surfaces"],
    )?;
    let ipc_member =
        IpcIdentifier::try_from_name(req_str(setting, map, "ipc_member")?).map_err(|_| {
            parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            )
        })?;
    let label_str = req_str(setting, map, "endpoint_label")?;
    let endpoint_label = IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
        label: label_str.to_owned(),
    })
    .map_err(|_| {
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::ConstraintViolation {
                setting,
                violation: SettingsConstraintViolationKind::InvalidEndpointOrRegistryUrl,
                expected_domain: Some(setting.catalogue_entry().value_domain),
                bound_field: None,
            },
            context: setting_failure_context(setting),
            unconsumed_single_use_input: None,
        })
    })?;
    let surfaces_val = map.get("presence_surfaces").ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::MissingRequiredField,
        )
    })?;
    let Some(surfaces_arr) = surfaces_val.as_array() else {
        return Err(parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ));
    };
    let mut presence_surfaces = BTreeSet::new();
    for item in surfaces_arr {
        let Some(name) = item.as_str() else {
            return Err(parse_failure(
                setting,
                SettingsDocumentParseFailureKind::UnexpectedFieldType,
            ));
        };
        let surface = IpcPresenceConfirmationSurface::try_from_name(name).map_err(|_| {
            parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            )
        })?;
        presence_surfaces.insert(surface);
    }
    let validated =
        ValidatedIpcEndpointConfig::try_new(ValidatedIpcEndpointConfigConstructorParams {
            ipc_member,
            endpoint_label,
            presence_surfaces,
        })?;
    Ok(SettingValue::IpcEndpointConfig(validated))
}
