//! Unit tests for validated pairing, publisher-issuance, trace-export, metrics-retention, job-concurrency, and IPC endpoint policy value objects in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use chain_port::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};
use ipc_port::declaration::IpcPresenceConfirmationSurface;
use pairing_stage_port::declaration::{
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingSasConfirmationFormDescriptor,
    PairingStageIdentifier,
};
use payment_port::declaration::{PaymentFundingMode, PaymentIdentifier};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PaymentAssetIdView, PaymentAssetKindIdentifier,
    build_payment_asset_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    ForbiddenSettingKind, MAX_JOB_CONCURRENCY, MAX_METRICS_RETENTION_HOURS, SettingIdentifier,
    SettingValueDomainKind, SettingsBoundFieldKind, TraceExportTargetIdentifier,
};
use crate::error::{SettingsConstraintViolationKind, SettingsLocalRefusalCause};

use super::test::expected_setting_local_error;

use super::{
    ActiveTraceExportTarget, JobConcurrencyFromWorkerPoolParamsOverrides, MetricsRetentionPreset,
    MetricsRetentionPresetParamsOverrides, PublisherCatalogDisclosureKind,
    ValidatedDevicePairingPolicy, ValidatedDevicePairingPolicyConstructorParamsOverrides,
    ValidatedDevicePairingPolicySpecParamsOverrides,
    ValidatedHttpsEndpointUrlConstructorParamsOverrides, ValidatedIpcEndpointConfig,
    ValidatedIpcEndpointConfigConstructorParamsOverrides,
    ValidatedIpcEndpointConfigParamsOverrides, ValidatedJobConcurrency,
    ValidatedJobConcurrencyConstructorParamsOverrides, ValidatedMetricsRetentionHours,
    ValidatedMetricsRetentionHoursConstructorParamsOverrides, ValidatedPairingAntiGrindingPair,
    ValidatedPricedPaymentBinding, ValidatedPricedPaymentBindingConstructorParamsOverrides,
    ValidatedPublisherIssuancePolicy, ValidatedPublisherIssuancePolicyConstructorParamsOverrides,
    ValidatedPublisherIssuanceSpec, ValidatedPublisherIssuanceSpecParamsOverrides,
    ValidatedTraceExportConfig, ValidatedTraceExportConfigConstructorParamsOverrides,
    ValidatedTraceExportConfigSpecParamsOverrides, ValidatedTraceExportSpec,
    build_job_concurrency_from_worker_pool_params, build_metrics_retention_preset_params,
    build_validated_device_pairing_policy_constructor_params,
    build_validated_device_pairing_policy_spec_params, build_validated_https_endpoint_url,
    build_validated_ipc_endpoint_config_constructor_params,
    build_validated_ipc_endpoint_config_params, build_validated_job_concurrency_constructor_params,
    build_validated_metrics_retention_hours_constructor_params,
    build_validated_priced_payment_binding,
    build_validated_priced_payment_binding_constructor_params,
    build_validated_publisher_issuance_policy_constructor_params,
    build_validated_publisher_issuance_spec_params,
    build_validated_trace_export_config_constructor_params,
    build_validated_trace_export_config_spec_params,
};

/// Covers: ST-03@v2, ST-08, LC-03, XA-02, XA-11, BRANCH-DEVICE-PAIRING-POLICY-INCOMPATIBLE, BRANCH-DEVICE-PAIRING-POLICY-VALID, BRANCH-PUBLISHER-ISSUANCE-CONFIDENTIAL-PAID-ON-BASE-FORBIDDEN, BRANCH-PUBLISHER-ISSUANCE-POLICY-INCOMPATIBLE, BRANCH-PUBLISHER-ISSUANCE-VALID, BRANCH-TRACE-EXPORT-CONFIG-INVALID, BRANCH-TRACE-EXPORT-CONFIG-VALID, BRANCH-METRICS-RETENTION-OUT-OF-BOUNDS, BRANCH-METRICS-RETENTION-VALID, BRANCH-JOB-CONCURRENCY-OUT-OF-BOUNDS, BRANCH-JOB-CONCURRENCY-VALID, BRANCH-IPC-ENDPOINT-CONFIG-EMPTY-SURFACES, BRANCH-IPC-ENDPOINT-CONFIG-VALID
/// Contract: device pairing, priced payment/publisher issuance, trace export, metrics retention, job concurrency, and IPC endpoint configs enforce all declared refusal and admission branches.
/// Arrange: invalid and valid inputs for each of the six policy value types.
/// Act: invoke try_new and infallible constructors/projectors across all six types.
/// Assert: every invalid case returns its exact refusal cause (including ForbiddenSetting::PublishConfidentialPaidCatalogOnBase) and every valid case preserves its accessors.
#[test]
fn pairing_publisher_trace_retention_concurrency_and_ipc_configs_enforce_contracts() {
    // Arrange & Act & Assert: device pairing
    let bad_pairing = ValidatedDevicePairingPolicy::try_new(
        build_validated_device_pairing_policy_constructor_params(
            ValidatedDevicePairingPolicyConstructorParamsOverrides {
                pairing_stage: Some(PairingStageIdentifier::Q17g),
                kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
                commit_reveal_form: Some(
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
                ),
                sas_confirmation_form: Some(
                    PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
                ),
            },
        ),
    );
    assert_eq!(
        bad_pairing,
        Err(expected_setting_local_error(
            SettingIdentifier::IdentityDevicePairingAction,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::IdentityDevicePairingAction,
                violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                expected_domain: Some(SettingValueDomainKind::DevicePairingPolicy),
                bound_field: None,
            },
        ))
    );
    let good_pairing = ValidatedDevicePairingPolicy::from_validated(
        build_validated_device_pairing_policy_spec_params(
            ValidatedDevicePairingPolicySpecParamsOverrides {
                pairing_stage: Some(PairingStageIdentifier::Q17g),
                kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
                anti_grinding_pair: Some(
                    ValidatedPairingAntiGrindingPair::Qr512WithOutOfBandPresence,
                ),
            },
        ),
    );
    assert_eq!(good_pairing.pairing_stage(), PairingStageIdentifier::Q17g);
    assert_eq!(
        good_pairing.kem_suite(),
        PairingKemSuite::HybridMlKem1024P384
    );
    assert_eq!(
        good_pairing.commit_reveal_form(),
        PairingCommitRevealFormDescriptor::ScannedQr512Commitment
    );
    assert_eq!(
        good_pairing.sas_confirmation_form(),
        PairingSasConfirmationFormDescriptor::QrOutOfBandPresence
    );

    // Arrange & Act & Assert: priced payment & publisher issuance
    let mismatched_asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
        view: Some(PaymentAssetIdView::Caip19ContractAsset(
            Caip19PaymentAssetView {
                asset_kind: PaymentAssetKindIdentifier::ContractAsset,
                asset_id: [0x61_u8; BYTES64_IDENTIFIER_BYTES],
                caip19_asset_type: "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
                    .to_owned(),
            },
        )),
    });
    let bad_asset_binding = ValidatedPricedPaymentBinding::try_new(
        build_validated_priced_payment_binding_constructor_params(
            ValidatedPricedPaymentBindingConstructorParamsOverrides {
                payment_member: Some(PaymentIdentifier::Native),
                payment_asset_id: Some(mismatched_asset),
                price: None,
                funding_mode: Some(PaymentFundingMode::BuyerSelfFunded),
            },
        ),
    );
    let bad_funding_binding = ValidatedPricedPaymentBinding::try_new(
        build_validated_priced_payment_binding_constructor_params(
            ValidatedPricedPaymentBindingConstructorParamsOverrides {
                payment_member: Some(PaymentIdentifier::Native),
                payment_asset_id: None,
                price: None,
                funding_mode: Some(PaymentFundingMode::SponsoredSubsidy),
            },
        ),
    );
    for err in [bad_asset_binding, bad_funding_binding] {
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::PublisherIssuancePolicy,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::PublisherIssuancePolicy,
                    violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                    expected_domain: Some(SettingValueDomainKind::PublisherIssuancePolicy),
                    bound_field: None,
                },
            ))
        );
    }

    let payment = build_validated_priced_payment_binding(
        ValidatedPricedPaymentBindingConstructorParamsOverrides::default(),
    );
    let confidential_paid_base = ValidatedPublisherIssuancePolicy::try_new(
        build_validated_publisher_issuance_policy_constructor_params(
            ValidatedPublisherIssuancePolicyConstructorParamsOverrides {
                target_chain: Some(ChainIdentifier::Base),
                available_for_sale: Some(true),
                disclosure: Some(PublisherCatalogDisclosureKind::ConfidentialEncrypted),
                base_pricing_policy: Some(Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof)),
                payment: Some(Some(payment.clone())),
                require_per_request_approval: Some(false),
            },
        ),
    );
    assert_eq!(
        confidential_paid_base,
        Err(expected_setting_local_error(
            SettingIdentifier::PublisherIssuancePolicy,
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::PublishConfidentialPaidCatalogOnBase,
            },
        ))
    );

    let incompatible_issuance_cases = [
        ValidatedPublisherIssuancePolicyConstructorParamsOverrides {
            target_chain: Some(ChainIdentifier::Base),
            available_for_sale: Some(false),
            disclosure: Some(PublisherCatalogDisclosureKind::PublicPlaintext),
            base_pricing_policy: Some(Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)),
            payment: Some(None),
            require_per_request_approval: Some(false),
        },
        ValidatedPublisherIssuancePolicyConstructorParamsOverrides {
            target_chain: Some(ChainIdentifier::Base),
            available_for_sale: Some(true),
            disclosure: Some(PublisherCatalogDisclosureKind::ConfidentialEncrypted),
            base_pricing_policy: Some(Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)),
            payment: Some(None),
            require_per_request_approval: Some(false),
        },
        ValidatedPublisherIssuancePolicyConstructorParamsOverrides {
            target_chain: Some(ChainIdentifier::Base),
            available_for_sale: Some(true),
            disclosure: Some(PublisherCatalogDisclosureKind::PublicPlaintext),
            base_pricing_policy: Some(Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)),
            payment: Some(Some(payment.clone())),
            require_per_request_approval: Some(false),
        },
        ValidatedPublisherIssuancePolicyConstructorParamsOverrides {
            target_chain: Some(ChainIdentifier::ChainPq),
            available_for_sale: Some(true),
            disclosure: Some(PublisherCatalogDisclosureKind::ConfidentialEncrypted),
            base_pricing_policy: Some(Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof)),
            payment: Some(Some(payment.clone())),
            require_per_request_approval: Some(false),
        },
    ];
    for overrides in incompatible_issuance_cases {
        let err = ValidatedPublisherIssuancePolicy::try_new(
            build_validated_publisher_issuance_policy_constructor_params(overrides),
        );
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::PublisherIssuancePolicy,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::PublisherIssuancePolicy,
                    violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                    expected_domain: Some(SettingValueDomainKind::PublisherIssuancePolicy),
                    bound_field: None,
                },
            ))
        );
    }

    let pq_paid = ValidatedPublisherIssuancePolicy::try_new(
        build_validated_publisher_issuance_policy_constructor_params(
            ValidatedPublisherIssuancePolicyConstructorParamsOverrides {
                target_chain: Some(ChainIdentifier::ChainPq),
                available_for_sale: Some(true),
                disclosure: Some(PublisherCatalogDisclosureKind::ConfidentialEncrypted),
                base_pricing_policy: Some(None),
                payment: Some(Some(payment)),
                require_per_request_approval: Some(true),
            },
        ),
    )
    .expect("confidential paid catalog on ChainPq must succeed");
    assert!(pq_paid.is_available_for_sale());
    assert!(pq_paid.admits_chain(ChainIdentifier::ChainPq));
    assert!(!pq_paid.admits_chain(ChainIdentifier::Base));
    let not_for_sale = ValidatedPublisherIssuancePolicy::from_validated(
        build_validated_publisher_issuance_spec_params(
            ValidatedPublisherIssuanceSpecParamsOverrides {
                spec: Some(ValidatedPublisherIssuanceSpec::NotAvailableForSale),
            },
        ),
    );
    assert!(!not_for_sale.is_available_for_sale());
    assert!(not_for_sale.admits_chain(ChainIdentifier::Base));
    assert!(not_for_sale.admits_chain(ChainIdentifier::ChainPq));

    // Arrange & Act & Assert: trace export config
    let bad_trace_missing_tls = ValidatedTraceExportConfig::try_new(
        build_validated_trace_export_config_constructor_params(
            ValidatedTraceExportConfigConstructorParamsOverrides {
                target: Some(TraceExportTargetIdentifier::OtlpGrpcTls13),
                tls_profile_form: Some(None),
                endpoint: None,
            },
        ),
    );
    let bad_trace_stray_endpoint = ValidatedTraceExportConfig::try_new(
        build_validated_trace_export_config_constructor_params(
            ValidatedTraceExportConfigConstructorParamsOverrides {
                target: Some(TraceExportTargetIdentifier::None),
                tls_profile_form: Some(None),
                endpoint: Some(Some(build_validated_https_endpoint_url(
                    ValidatedHttpsEndpointUrlConstructorParamsOverrides::default(),
                ))),
            },
        ),
    );
    for err in [bad_trace_missing_tls, bad_trace_stray_endpoint] {
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::DiagnosticsTraceExportTarget,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::DiagnosticsTraceExportTarget,
                    violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                    expected_domain: Some(SettingValueDomainKind::TraceExportTarget),
                    bound_field: None,
                },
            ))
        );
    }
    let enabled_trace = ValidatedTraceExportConfig::from_validated(
        build_validated_trace_export_config_spec_params(
            ValidatedTraceExportConfigSpecParamsOverrides {
                spec: Some(ValidatedTraceExportSpec::Enabled {
                    target: ActiveTraceExportTarget::OtlpHttpTls13,
                    tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    endpoint: build_validated_https_endpoint_url(
                        ValidatedHttpsEndpointUrlConstructorParamsOverrides::default(),
                    ),
                }),
            },
        ),
    );
    assert_eq!(
        enabled_trace.target(),
        TraceExportTargetIdentifier::OtlpHttpTls13
    );
    assert_eq!(
        enabled_trace.tls_profile_form(),
        Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint)
    );
    assert!(enabled_trace.endpoint().is_some());

    // Arrange & Act & Assert: metrics retention
    for bad_hours in [0_u32, MAX_METRICS_RETENTION_HOURS.saturating_add(1)] {
        let err = ValidatedMetricsRetentionHours::try_new(
            build_validated_metrics_retention_hours_constructor_params(
                ValidatedMetricsRetentionHoursConstructorParamsOverrides {
                    hours: Some(bad_hours),
                },
            ),
        );
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::DiagnosticsMetricsRetention,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::DiagnosticsMetricsRetention,
                    violation: SettingsConstraintViolationKind::OutOfBounds,
                    expected_domain: Some(SettingValueDomainKind::MetricsRetention),
                    bound_field: Some(SettingsBoundFieldKind::MetricsRetentionHours),
                },
            ))
        );
    }
    let preset_retention = ValidatedMetricsRetentionHours::from_preset(
        build_metrics_retention_preset_params(MetricsRetentionPresetParamsOverrides {
            preset: Some(MetricsRetentionPreset::ThirtyDays720h),
        }),
    );
    assert_eq!(preset_retention.hours(), 720);

    // Arrange & Act & Assert: job concurrency
    for bad_jobs in [0_u16, MAX_JOB_CONCURRENCY.saturating_add(1)] {
        let err =
            ValidatedJobConcurrency::try_new(build_validated_job_concurrency_constructor_params(
                ValidatedJobConcurrencyConstructorParamsOverrides {
                    max_concurrent_jobs: Some(bad_jobs),
                },
            ));
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::AdvancedJobConcurrency,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::AdvancedJobConcurrency,
                    violation: SettingsConstraintViolationKind::OutOfBounds,
                    expected_domain: Some(SettingValueDomainKind::JobConcurrency),
                    bound_field: Some(SettingsBoundFieldKind::MaxConcurrentJobs),
                },
            ))
        );
    }
    let from_pool = ValidatedJobConcurrency::from_worker_pool_sizes(
        build_job_concurrency_from_worker_pool_params(
            JobConcurrencyFromWorkerPoolParamsOverrides::default(),
        ),
    );
    assert_eq!(from_pool.max_concurrent_jobs(), 16);

    // Arrange & Act & Assert: IPC endpoint config
    let empty_ipc = ValidatedIpcEndpointConfig::try_new(
        build_validated_ipc_endpoint_config_constructor_params(
            ValidatedIpcEndpointConfigConstructorParamsOverrides {
                ipc_member: None,
                endpoint_label: None,
                presence_surfaces: Some(BTreeSet::new()),
            },
        ),
    );
    assert_eq!(
        empty_ipc,
        Err(expected_setting_local_error(
            SettingIdentifier::AdvancedIpcEndpointPath,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::AdvancedIpcEndpointPath,
                violation: SettingsConstraintViolationKind::EmptyRequiredMemberSet,
                expected_domain: Some(SettingValueDomainKind::IpcEndpointConfig),
                bound_field: None,
            },
        ))
    );
    let valid_ipc = ValidatedIpcEndpointConfig::from_validated(
        build_validated_ipc_endpoint_config_params(ValidatedIpcEndpointConfigParamsOverrides {
            ipc_member: None,
            endpoint_label: None,
            primary_presence_surface: Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
            additional_presence_surfaces: Some(BTreeSet::from([
                IpcPresenceConfirmationSurface::PlatformNativePrompt,
            ])),
        }),
    );
    assert_eq!(valid_ipc.presence_surfaces().len(), 2);
} // pairing_publisher_trace_retention_concurrency_and_ipc_configs_enforce_contracts
