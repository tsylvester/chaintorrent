//! Seeded `proptest` valid-settings and shrinking malformed-settings generators for [`super`] (`XA-01@v2`, `LC-03`, `XA-10@v3`, `XA-11@v2`, `R-14`).

#![allow(clippy::expect_used)]

use chain_port::declaration::{
    DistinctBaseContractPairOverrides, ValidatedBasePricingPolicySet,
    build_distinct_base_contract_pair,
};
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainIdConstructorParamsOverrides, build_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::{
    TlsKeyExchangeGroupIdentifier, TlsProfileDescriptorFormDescriptor,
    arb_tls_profile_descriptor_for_form,
};
use serde_json::{Map, Value, json};

use super::interface::{
    BASE_MAINNET_CHAIN_ID, BASE_SEPOLIA_CHAIN_ID, BaseArchiveEndpointListConstructorParams,
    BaseChainAdapterSettingsStrategy, BaseEndpointRole, BaseGasOracleSettingsConstructorParams,
    BaseRetryAndDeadlineSettingsConstructorParams, BaseRpcEndpointListConstructorParams,
    BaseSettingsJsonBytesStrategy, BaseSettingsJsonValueStrategy, HttpsRpcEndpointUrl,
    HttpsRpcEndpointUrlConstructorParams, MAX_ARCHIVE_ENDPOINTS, MAX_CALL_DEADLINE_MILLIS,
    MAX_FEE_HISTORY_BLOCKS, MAX_GAS_FEE_MULTIPLIER_BPS, MAX_L1_DATA_FEE_BUFFER_BPS,
    MAX_MAX_FEE_PER_GAS_WEI, MAX_PRIORITY_FEE_WEI, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BASE_BACKOFF_MILLIS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_RPC_ENDPOINTS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_OBJECT_KEYS,
    MAX_SETTINGS_STRING_BYTES, MIN_ARCHIVE_ENDPOINTS, MIN_CALL_DEADLINE_MILLIS,
    MIN_FEE_HISTORY_BLOCKS, MIN_GAS_FEE_MULTIPLIER_BPS, MIN_L1_DATA_FEE_BUFFER_BPS,
    MIN_MAX_FEE_PER_GAS_WEI, MIN_PRIORITY_FEE_WEI, MIN_RETRY_BASE_BACKOFF_MILLIS,
    MIN_RETRY_MAX_BACKOFF_MILLIS, MIN_RPC_ENDPOINTS,
};
use super::mock::{BaseChainAdapterSettingsOverrides, build_base_chain_adapter_settings};

fn base_valid_tls_webpki_json() -> Value {
    json!({
        "form": "tls_profile_webpki_browser_endpoint",
        "primary_group": "secp384r1_mlkem1024",
        "fallback_floor_group": "x25519_mlkem768",
        "cipher_suite": "tls_aes_256_gcm_sha384",
        "peer_authentication_mode": "webpki_hybrid_chain",
        "classical_only_ecdhe_enabled": false,
        "kyber_draft_enabled": false,
        "fips203_ek_validation_required": true,
        "hedged_encapsulation_rng_required": true,
        "zero_rtt_early_data_enabled": false
    })
}

fn base_valid_tls_pinned_json(fill_hex: &str) -> Value {
    let commitment = format!("0x{}", fill_hex.repeat(64));
    json!({
        "form": "tls_profile_pinned_ml_dsa_87_channel",
        "primary_group": "secp384r1_mlkem1024",
        "fallback_floor_group": "secp384r1_mlkem1024",
        "cipher_suite": "tls_aes_256_gcm_sha384",
        "peer_authentication_mode": "pinned_pure_ml_dsa_87",
        "classical_only_ecdhe_enabled": false,
        "kyber_draft_enabled": false,
        "fips203_ek_validation_required": true,
        "hedged_encapsulation_rng_required": true,
        "zero_rtt_early_data_enabled": false,
        "pinned_peer_scheme": "ml_dsa_87",
        "pinned_mldsa87_key_commitment": commitment
    })
}

pub(super) fn base_valid_settings_json_value() -> Value {
    json!({
        "schema_version": "v1",
        "chain_id": BASE_MAINNET_CHAIN_ID,
        "rpc_endpoints": [
            "https://base-rpc-1.example.invalid",
            "https://base-rpc-2.example.invalid",
            "https://base-rpc-3.example.invalid"
        ],
        "archive_endpoints": [
            "https://base-archive-1.example.invalid"
        ],
        "registry_contract": "0x1111111111111111111111111111111111111111",
        "adapter_registry_contract": "0x2222222222222222222222222222222222222222",
        "pricing_policy_set": "zero_price_public_only",
        "tls_profile": base_valid_tls_webpki_json(),
        "prefer_own_node": false
    })
}

fn make_hex_address(fill_byte: u8) -> String {
    format!("0x{:02x}", fill_byte)
        .chars()
        .take(2)
        .chain(format!("{fill_byte:02x}").repeat(20).chars())
        .collect()
}

/// Multi-sample `proptest` strategy generating valid [`super::BaseChainAdapterSettings`] instances.
pub fn arb_valid_base_chain_adapter_settings() -> BaseChainAdapterSettingsStrategy {
    let chain_id_strat = prop_oneof![
        Just(BASE_MAINNET_CHAIN_ID),
        Just(BASE_SEPOLIA_CHAIN_ID),
        1_u64..=10_000_000_u64,
    ];
    let rpc_count_strat = MIN_RPC_ENDPOINTS..=MAX_RPC_ENDPOINTS;
    let archive_count_strat = MIN_ARCHIVE_ENDPOINTS..=MAX_ARCHIVE_ENDPOINTS;
    let contract_pair_strat = (1_u8..=254_u8).prop_map(|seed| {
        let second = seed.saturating_add(1);
        let reg = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [seed; EVM_PRINCIPAL_ID_BYTES],
            })),
        });
        let adapter = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [second; EVM_PRINCIPAL_ID_BYTES],
            })),
        });
        build_distinct_base_contract_pair(DistinctBaseContractPairOverrides {
            registry_contract: Some(reg),
            adapter_registry_contract: Some(adapter),
        })
    });
    let pricing_strat = prop_oneof![
        Just(ValidatedBasePricingPolicySet::ZeroPricePublicOnly),
        Just(ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof),
    ];
    let tls_strat = prop_oneof![
        arb_tls_profile_descriptor_for_form(
            TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
        ),
        arb_tls_profile_descriptor_for_form(
            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint
        ),
    ];
    let retry_strat = (
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        0_u8..=MAX_RETRY_ATTEMPTS,
        MIN_RETRY_BASE_BACKOFF_MILLIS..=MAX_RETRY_BASE_BACKOFF_MILLIS,
        MIN_RETRY_MAX_BACKOFF_MILLIS..=MAX_RETRY_MAX_BACKOFF_MILLIS,
    )
        .prop_map(|(deadline, attempts, raw_base, raw_max)| {
            let max_backoff = raw_max.max(raw_base);
            let base_backoff = if attempts >= 1 {
                raw_base.min(deadline)
            } else {
                raw_base
            };
            let bounded_max = max_backoff.max(base_backoff);
            super::interface::BaseRetryAndDeadlineSettings::try_new(
                BaseRetryAndDeadlineSettingsConstructorParams {
                    call_deadline_millis: deadline,
                    max_retry_attempts: attempts,
                    retry_base_backoff_millis: base_backoff,
                    retry_max_backoff_millis: bounded_max,
                },
            )
            .expect("generated retry and deadline settings must be valid")
        });
    let gas_strat = (
        MIN_GAS_FEE_MULTIPLIER_BPS..=MAX_GAS_FEE_MULTIPLIER_BPS,
        MIN_PRIORITY_FEE_WEI..=MAX_PRIORITY_FEE_WEI,
        MIN_MAX_FEE_PER_GAS_WEI..=MAX_MAX_FEE_PER_GAS_WEI,
        MIN_L1_DATA_FEE_BUFFER_BPS..=MAX_L1_DATA_FEE_BUFFER_BPS,
        MIN_FEE_HISTORY_BLOCKS..=MAX_FEE_HISTORY_BLOCKS,
    )
        .prop_map(|(mult, raw_prio, raw_max_fee, l1_buf, history)| {
            let max_fee = raw_max_fee.max(raw_prio);
            super::interface::BaseGasOracleSettings::try_new(
                BaseGasOracleSettingsConstructorParams {
                    gas_fee_multiplier_bps: mult,
                    max_priority_fee_per_gas_wei: raw_prio,
                    max_fee_per_gas_wei: max_fee,
                    l1_data_fee_buffer_bps: l1_buf,
                    fee_history_blocks: history,
                },
            )
            .expect("generated gas oracle settings must be valid")
        });

    (
        chain_id_strat,
        rpc_count_strat,
        archive_count_strat,
        contract_pair_strat,
        pricing_strat,
        tls_strat,
        retry_strat,
        gas_strat,
        any::<bool>(),
    )
        .prop_map(
            |(
                chain_id,
                rpc_count,
                archive_count,
                contracts,
                pricing_policy_set,
                tls_profile,
                retry_and_deadline,
                gas_oracle,
                prefer_own_node,
            )| {
                let rpc_urls: Vec<HttpsRpcEndpointUrl> = (0..rpc_count)
                    .map(|idx| {
                        HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
                            role: BaseEndpointRole::QuorumRpc,
                            url: format!("https://rpc-{idx}.base.invalid"),
                        })
                        .expect("valid generated rpc url")
                    })
                    .collect();
                let archive_urls: Vec<HttpsRpcEndpointUrl> = (0..archive_count)
                    .map(|idx| {
                        HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
                            role: BaseEndpointRole::ArchiveHistory,
                            url: format!("https://archive-{idx}.base.invalid"),
                        })
                        .expect("valid generated archive url")
                    })
                    .collect();
                build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides {
                    caip2_chain_id: Some(build_eip155_caip2_chain_id(
                        Eip155Caip2ChainIdConstructorParamsOverrides {
                            chain_id: Some(chain_id),
                        },
                    )),
                    rpc_endpoints: Some(
                        super::interface::BaseRpcEndpointList::try_new(
                            BaseRpcEndpointListConstructorParams {
                                endpoints: rpc_urls,
                            },
                        )
                        .expect("valid generated rpc list"),
                    ),
                    archive_endpoints: Some(
                        super::interface::BaseArchiveEndpointList::try_new(
                            BaseArchiveEndpointListConstructorParams {
                                endpoints: archive_urls,
                            },
                        )
                        .expect("valid generated archive list"),
                    ),
                    contracts: Some(contracts),
                    pricing_policy_set: Some(pricing_policy_set),
                    tls_profile: Some(tls_profile),
                    retry_and_deadline: Some(retry_and_deadline),
                    gas_oracle: Some(gas_oracle),
                    prefer_own_node: Some(prefer_own_node),
                    ..BaseChainAdapterSettingsOverrides::default()
                })
            },
        )
        .boxed()
}

/// Multi-sample `proptest` strategy generating valid raw JSON bytes admitted by [`super::admit_base_chain_settings`].
pub fn arb_valid_base_settings_json_bytes() -> BaseSettingsJsonBytesStrategy {
    let chain_id_strat = prop_oneof![Just(BASE_MAINNET_CHAIN_ID), Just(BASE_SEPOLIA_CHAIN_ID)];
    let pricing_strat = prop_oneof![
        Just("zero_price_public_only"),
        Just("with_project_dogfood_flow_proof"),
    ];
    let tls_strat = prop_oneof![
        Just(base_valid_tls_webpki_json()),
        Just(base_valid_tls_pinned_json("ab")),
    ];
    let contract_seed_strat = 1_u8..=250_u8;

    (
        chain_id_strat,
        pricing_strat,
        tls_strat,
        contract_seed_strat,
        MIN_RPC_ENDPOINTS..=6_usize,
        MIN_ARCHIVE_ENDPOINTS..=3_usize,
        any::<bool>(),
    )
        .prop_map(
            |(chain_id, pricing, tls, seed, rpc_count, archive_count, prefer_own_node)| {
                let rpc_endpoints: Vec<Value> = (0..rpc_count)
                    .map(|idx| Value::String(format!("https://rpc-{idx}.base.invalid")))
                    .collect();
                let archive_endpoints: Vec<Value> = (0..archive_count)
                    .map(|idx| Value::String(format!("https://archive-{idx}.base.invalid")))
                    .collect();
                let reg = make_hex_address(seed);
                let adapter = make_hex_address(seed.saturating_add(1));
                let doc = json!({
                    "schema_version": "v1",
                    "chain_id": chain_id,
                    "rpc_endpoints": rpc_endpoints,
                    "archive_endpoints": archive_endpoints,
                    "registry_contract": reg,
                    "adapter_registry_contract": adapter,
                    "pricing_policy_set": pricing,
                    "tls_profile": tls,
                    "prefer_own_node": prefer_own_node
                });
                serde_json::to_vec(&doc).expect("valid JSON settings serialize cleanly")
            },
        )
        .boxed()
}

/// Shrinking `proptest` strategy generating malformed `serde_json::Value` documents refused by [`super::admit_base_chain_settings`].
pub fn arb_malformed_base_settings_json_value() -> BaseSettingsJsonValueStrategy {
    let non_object_root = prop_oneof![
        Just(Value::Null),
        Just(Value::Bool(true)),
        Just(json!(42)),
        Just(json!("not_an_object")),
        Just(json!([1, 2, 3])),
    ];

    let deep_nesting = (1_usize..=4_usize).prop_map(|extra| {
        let mut current = Value::Bool(true);
        let depth = MAX_SETTINGS_JSON_DEPTH.saturating_add(extra);
        for _ in 0..depth {
            current = Value::Array(vec![current]);
        }
        let mut doc = base_valid_settings_json_value();
        if let Value::Object(ref mut map) = doc {
            map.insert("prefer_own_node".to_owned(), current);
        }
        doc
    });

    let too_many_keys = (1_usize..=4_usize).prop_map(|extra| {
        let mut map = Map::new();
        let total = MAX_SETTINGS_OBJECT_KEYS.saturating_add(extra);
        for idx in 0..total {
            map.insert(format!("k_{idx}"), Value::Bool(true));
        }
        Value::Object(map)
    });

    let oversized_string = (1_usize..=32_usize).prop_map(|extra| {
        let mut doc = base_valid_settings_json_value();
        if let Value::Object(ref mut map) = doc {
            let len = MAX_SETTINGS_STRING_BYTES.saturating_add(extra);
            map.insert("schema_version".to_owned(), Value::String("a".repeat(len)));
        }
        doc
    });

    let unknown_key = Just({
        let mut doc = base_valid_settings_json_value();
        if let Value::Object(ref mut map) = doc {
            map.insert("unexpected_field".to_owned(), Value::Bool(true));
        }
        doc
    });

    let bad_endpoints = prop_oneof![
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                map.insert(
                    "rpc_endpoints".to_owned(),
                    json!([
                        "http://insecure.invalid",
                        "https://b.invalid",
                        "https://c.invalid"
                    ]),
                );
            }
            doc
        }),
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                map.insert(
                    "rpc_endpoints".to_owned(),
                    json!([
                        "https://user:pass@rpc.invalid",
                        "https://b.invalid",
                        "https://c.invalid"
                    ]),
                );
            }
            doc
        }),
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                map.insert(
                    "rpc_endpoints".to_owned(),
                    json!([
                        "https://dup.invalid",
                        "https://dup.invalid",
                        "https://c.invalid"
                    ]),
                );
            }
            doc
        }),
    ];

    let bad_tls = prop_oneof![
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                let mut tls = base_valid_tls_webpki_json();
                if let Value::Object(ref mut tmap) = tls {
                    tmap.insert("zero_rtt_early_data_enabled".to_owned(), Value::Bool(true));
                }
                map.insert("tls_profile".to_owned(), tls);
            }
            doc
        }),
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                let mut tls = base_valid_tls_webpki_json();
                if let Value::Object(ref mut tmap) = tls {
                    tmap.insert("classical_only_ecdhe_enabled".to_owned(), Value::Bool(true));
                }
                map.insert("tls_profile".to_owned(), tls);
            }
            doc
        }),
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                let mut tls = base_valid_tls_webpki_json();
                if let Value::Object(ref mut tmap) = tls {
                    tmap.insert(
                        "primary_group".to_owned(),
                        Value::String(
                            TlsKeyExchangeGroupIdentifier::X25519MlKem768
                                .name()
                                .to_owned(),
                        ),
                    );
                }
                map.insert("tls_profile".to_owned(), tls);
            }
            doc
        }),
    ];

    let bad_contracts_and_policy = prop_oneof![
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                map.insert(
                    "registry_contract".to_owned(),
                    Value::String("0x0000000000000000000000000000000000000000".to_owned()),
                );
            }
            doc
        }),
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                map.insert(
                    "adapter_registry_contract".to_owned(),
                    Value::String("0x1111111111111111111111111111111111111111".to_owned()),
                );
            }
            doc
        }),
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                map.insert(
                    "pricing_policy_set".to_owned(),
                    Value::String("confidential_paid_catalog".to_owned()),
                );
            }
            doc
        }),
    ];

    let bad_numeric_bounds = prop_oneof![
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                map.insert("call_deadline_millis".to_owned(), json!(10));
            }
            doc
        }),
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                map.insert("retry_base_backoff_millis".to_owned(), json!(10_000));
                map.insert("retry_max_backoff_millis".to_owned(), json!(500));
            }
            doc
        }),
        Just({
            let mut doc = base_valid_settings_json_value();
            if let Value::Object(ref mut map) = doc {
                map.insert(
                    "gas_oracle".to_owned(),
                    json!({
                        "max_priority_fee_per_gas_wei": 500_000_000_u64,
                        "max_fee_per_gas_wei": 100_000_000_u64
                    }),
                );
            }
            doc
        }),
    ];

    prop_oneof![
        non_object_root,
        deep_nesting,
        too_many_keys,
        oversized_string,
        unknown_key,
        bad_endpoints,
        bad_tls,
        bad_contracts_and_policy,
        bad_numeric_bounds,
    ]
    .boxed()
}

/// Shrinking `proptest` strategy generating malformed raw JSON byte payloads refused by [`super::admit_base_chain_settings`].
pub fn arb_malformed_base_settings_json_bytes() -> BaseSettingsJsonBytesStrategy {
    let oversized_bytes = (1_usize..=128_usize).prop_map(|extra| {
        let len = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(extra);
        vec![b' '; len]
    });
    let malformed_syntax = prop_oneof![
        Just(b"".to_vec()),
        Just(b"{".to_vec()),
        Just(b"{\"schema_version\":".to_vec()),
        Just(vec![0xFF_u8, 0xFE_u8, 0xFD_u8]),
    ];
    let serialized_malformed_value = arb_malformed_base_settings_json_value()
        .prop_map(|val| serde_json::to_vec(&val).expect("JSON value serializes cleanly"));

    prop_oneof![
        oversized_bytes,
        malformed_syntax,
        serialized_malformed_value,
    ]
    .boxed()
}
