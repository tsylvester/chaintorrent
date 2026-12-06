#![allow(dead_code, clippy::too_many_arguments)]

use std::ffi::OsString;
use std::path::PathBuf;

use super::interface::{
    AdjustmentTable, BenchmarkConcreteTable, BenchmarkTable, CanonicalValueTable, ChainTable,
    ConfigArguments, ConfigDocument, ContextTable, CurveLibrariesTable, CurveTable, DeploymentRecordsTable,
    DestinationTable, GenerateKindTable, GenerateTable, IdentitiesTable, LayersDeps, LayersFn, LayersParams,
    LayersPayload, LayersReturn, LayersSuccessReturn, LibraryTable, MeasurementTable,
    NetworkProfileTable, OutputTable, ReportTable, SelectionsTable, StatementsTable,
};

const LAYERS_DEFAULTS_TEXT: &str = r#"
[selections]
random_source = "operating_system"
hash_to_scalar = "keccak256"
chain_forms = "evm"
chain_forms_identifier = "evm_v1"
chain = "base"
kem = "bb1_depth_one"
key_agreement = "pairing_elgamal"
delivery_proof = "schnorr_fs"
generate = "solidity"
verifier = "evm"
identity_scope = "entitlement"
envelope_algebra = "pairing_elgamal"
delivery_statement_version = "v1"

[chain.members.base]
endpoint = "https://mainnet.base.org"
settlement_endpoint = "https://ethereum-rpc.publicnode.com"
chain_identifier = "8453"
registry = "0xdddddddddddddddddddddddddddddddddddddddd"
entitlement_contract = "0x0000000000000000000000000000000000000000"
anchor_state_registry = "0x909f6cf47ed12f010a796527f562bfc26c7f4e72"
batch_page_limit = "64"

[deployment_records]

[statements.mint]
suite_identifier = "0x3333333333333333333333333333333333333333333333333333333333333333"
suite_version = 1
asset_root = "0x4444444444444444444444444444444444444444444444444444444444444444"
parameter_set_identifier = "0x5555555555555555555555555555555555555555555555555555555555555555"
source_entitlement = { kind = "uint256", value = "101" }
target_entitlement = { kind = "uint256", value = "102" }
old_interval = { kind = "uint64", value = "1" }
new_interval = { kind = "uint64", value = "2" }
seller = { kind = "bytes20", value = "0x9999999999999999999999999999999999999999" }
buyer = { kind = "bytes20", value = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
expiry = 1000
purpose = 1

[statements.transfer]
suite_identifier = "0x3333333333333333333333333333333333333333333333333333333333333333"
suite_version = 1
asset_root = "0x4444444444444444444444444444444444444444444444444444444444444444"
parameter_set_identifier = "0x5555555555555555555555555555555555555555555555555555555555555555"
source_entitlement = { kind = "uint256", value = "101" }
target_entitlement = { kind = "uint256", value = "102" }
old_interval = { kind = "uint64", value = "1" }
new_interval = { kind = "uint64", value = "2" }
seller = { kind = "bytes20", value = "0x9999999999999999999999999999999999999999" }
buyer = { kind = "bytes20", value = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
expiry = 1000
purpose = 2

[identities]
proof = "0x6666666666666666666666666666666666666666666666666666666666666666"
mapping = ["0x7777777777777777777777777777777777777777777777777777777777777777"]

[generate.kinds.G1Addition]
count = 2

[generate.members.solidity]
foundry_root = "contracts/evm"
generated_directory = ["generated"]
compiler_version = "0.8.38"
license = "UNLICENSED"

[generate.members.solidity.kinds.G1Addition]
file = "g1_addition.txt"
struct_name = "G1AdditionVector"
decode_function = "decodeG1Addition"
path_constant = "G1_ADDITION_PATH"
constants_library = { file = "constants-a.sol", library = "ConstantsA" }
records_library = { file = "records-a.sol", library = "RecordsA" }

[benchmark]
iterations = 1

[measurement]
iterations = 1
conditions = "conditions-a"

[report]
destinations = [{ kind = "standard_output" }]
piece_group_size = 16384
primary_curve = "bls12381"

[output]
destinations = [{ kind = "standard_output" }]
"#;

#[derive(Default)]
pub struct CanonicalValueTableOverrides {
    pub kind: Option<String>,
    pub value: Option<String>,
}

pub fn build_canonical_value_table(overrides: CanonicalValueTableOverrides) -> CanonicalValueTable {
    CanonicalValueTable {
        kind: overrides.kind.unwrap_or_else(|| "uint256".to_string()),
        value: overrides.value.unwrap_or_else(|| "1".to_string()),
    }
}

#[derive(Default)]
pub struct CurveTableOverrides {
    pub label: Option<String>,
    pub pairing_concrete: Option<String>,
    pub target_group_encoding: Option<String>,
}

pub fn build_curve_table(overrides: CurveTableOverrides) -> CurveTable {
    CurveTable {
        label: overrides.label.unwrap_or_else(|| "curve-a".to_string()),
        pairing_concrete: overrides
            .pairing_concrete
            .unwrap_or_else(|| "concrete-a".to_string()),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or_else(|| "encoding-a".to_string()),
    }
}

#[derive(Default)]
pub struct BenchmarkConcreteTableOverrides {
    pub pairing_concrete: Option<String>,
    pub target_group_encoding: Option<String>,
}

pub fn build_benchmark_concrete_table(
    overrides: BenchmarkConcreteTableOverrides,
) -> BenchmarkConcreteTable {
    BenchmarkConcreteTable {
        pairing_concrete: overrides
            .pairing_concrete
            .unwrap_or_else(|| "concrete-a".to_string()),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or_else(|| "encoding-a".to_string()),
    }
}

#[derive(Default)]
pub struct SelectionsTableOverrides {
    pub random_source: Option<String>,
    pub hash_to_scalar: Option<String>,
    pub chain_forms: Option<String>,
    pub chain_forms_identifier: Option<String>,
    pub chain: Option<String>,
    pub kem: Option<String>,
    pub key_agreement: Option<String>,
    pub delivery_proof: Option<String>,
    pub generate: Option<String>,
    pub verifier: Option<String>,
    pub identity_scope: Option<String>,
    pub envelope_algebra: Option<String>,
    pub delivery_statement_version: Option<String>,
    pub pairing_concretes: Option<Option<Vec<String>>>,
    pub target_group_encodings: Option<Option<Vec<String>>>,
    pub encodings: Option<Option<Vec<String>>>,
}

pub fn build_selections_table(overrides: SelectionsTableOverrides) -> SelectionsTable {
    SelectionsTable {
        random_source: overrides
            .random_source
            .unwrap_or_else(|| "operating_system".to_string()),
        hash_to_scalar: overrides
            .hash_to_scalar
            .unwrap_or_else(|| "keccak256".to_string()),
        chain_forms: overrides.chain_forms.unwrap_or_else(|| "evm".to_string()),
        chain_forms_identifier: overrides
            .chain_forms_identifier
            .unwrap_or_else(|| "evm_v1".to_string()),
        chain: overrides.chain.unwrap_or_else(|| "base".to_string()),
        kem: overrides.kem.unwrap_or_else(|| "bb1_depth_one".to_string()),
        key_agreement: overrides
            .key_agreement
            .unwrap_or_else(|| "pairing_elgamal".to_string()),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| "schnorr_fs".to_string()),
        generate: overrides
            .generate
            .unwrap_or_else(|| "solidity".to_string()),
        verifier: overrides.verifier.unwrap_or_else(|| "evm".to_string()),
        identity_scope: overrides
            .identity_scope
            .unwrap_or_else(|| "entitlement".to_string()),
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or_else(|| "pairing_elgamal".to_string()),
        delivery_statement_version: overrides
            .delivery_statement_version
            .unwrap_or_else(|| "v1".to_string()),
        pairing_concretes: overrides.pairing_concretes.unwrap_or(None),
        target_group_encodings: overrides.target_group_encodings.unwrap_or(None),
        encodings: overrides.encodings.unwrap_or(None),
    }
}

#[derive(Default)]
pub struct ChainTableOverrides {
    pub members: Option<std::collections::BTreeMap<String, serde_json::Value>>,
}

pub fn build_chain_table(overrides: ChainTableOverrides) -> ChainTable {
    ChainTable {
        members: overrides.members.unwrap_or_else(|| {
            std::collections::BTreeMap::from([(
                "base".to_string(),
                serde_json::json!({
                    "endpoint": "https://mainnet.base.org",
                    "settlement_endpoint": "https://ethereum-rpc.publicnode.com",
                    "chain_identifier": "8453",
                    "registry": "0xdddddddddddddddddddddddddddddddddddddddd",
                    "entitlement_contract": "0x0000000000000000000000000000000000000000",
                    "anchor_state_registry": "0x909f6cf47ed12f010a796527f562bfc26c7f4e72",
                    "batch_page_limit": "64"
                }),
            )])
        }),
    }
}

#[derive(Default)]
pub struct NetworkProfileTableOverrides {
    pub chain_identifier: Option<CanonicalValueTable>,
    pub entitlement_contract: Option<CanonicalValueTable>,
    pub deployment_records: Option<std::collections::BTreeMap<String, CanonicalValueTable>>,
    pub gas_price_oracle: Option<CanonicalValueTable>,
    pub verifier_endpoint: Option<String>,
    pub precompile_encodings: Option<Vec<String>>,
}

pub fn build_network_profile_table(overrides: NetworkProfileTableOverrides) -> NetworkProfileTable {
    NetworkProfileTable {
        chain_identifier: overrides.chain_identifier.unwrap_or_else(|| {
            build_canonical_value_table(CanonicalValueTableOverrides::default())
        }),
        entitlement_contract: overrides.entitlement_contract.unwrap_or_else(|| {
            build_canonical_value_table(CanonicalValueTableOverrides {
                kind: Some("bytes20".to_string()),
                value: Some("0x1111111111111111111111111111111111111111".to_string()),
            })
        }),
        deployment_records: overrides.deployment_records.unwrap_or_else(|| {
            std::collections::BTreeMap::from([(
                "curve-a".to_string(),
                build_canonical_value_table(CanonicalValueTableOverrides {
                    kind: Some("bytes20".to_string()),
                    value: Some("0x2222222222222222222222222222222222222222".to_string()),
                }),
            )])
        }),
        gas_price_oracle: overrides.gas_price_oracle.unwrap_or_else(|| {
            build_canonical_value_table(CanonicalValueTableOverrides {
                kind: Some("bytes20".to_string()),
                value: Some("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
            })
        }),
        verifier_endpoint: overrides
            .verifier_endpoint
            .unwrap_or_else(|| "http://endpoint-a.test".to_string()),
        precompile_encodings: overrides
            .precompile_encodings
            .unwrap_or_else(|| vec!["encoding-a".to_string()]),
    }
}

#[derive(Default)]
pub struct ContextTableOverrides {
    pub suite_identifier: Option<String>,
    pub suite_version: Option<u32>,
    pub asset_root: Option<String>,
    pub parameter_set_identifier: Option<String>,
    pub source_entitlement: Option<CanonicalValueTable>,
    pub target_entitlement: Option<CanonicalValueTable>,
    pub old_interval: Option<CanonicalValueTable>,
    pub new_interval: Option<CanonicalValueTable>,
    pub seller: Option<CanonicalValueTable>,
    pub buyer: Option<CanonicalValueTable>,
    pub expiry: Option<u64>,
    pub purpose: Option<u16>,
}

pub fn build_context_table(overrides: ContextTableOverrides) -> ContextTable {
    ContextTable {
        suite_identifier: overrides.suite_identifier.unwrap_or_else(|| {
            "0x3333333333333333333333333333333333333333333333333333333333333333".to_string()
        }),
        suite_version: overrides.suite_version.unwrap_or(1),
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            "0x4444444444444444444444444444444444444444444444444444444444444444".to_string()
        }),
        parameter_set_identifier: overrides.parameter_set_identifier.unwrap_or_else(|| {
            "0x5555555555555555555555555555555555555555555555555555555555555555".to_string()
        }),
        source_entitlement: overrides.source_entitlement.unwrap_or_else(|| {
            build_canonical_value_table(CanonicalValueTableOverrides {
                kind: Some("uint256".to_string()),
                value: Some("101".to_string()),
            })
        }),
        target_entitlement: overrides.target_entitlement.unwrap_or_else(|| {
            build_canonical_value_table(CanonicalValueTableOverrides {
                kind: Some("uint256".to_string()),
                value: Some("102".to_string()),
            })
        }),
        old_interval: overrides.old_interval.unwrap_or_else(|| {
            build_canonical_value_table(CanonicalValueTableOverrides {
                kind: Some("uint64".to_string()),
                value: Some("1".to_string()),
            })
        }),
        new_interval: overrides.new_interval.unwrap_or_else(|| {
            build_canonical_value_table(CanonicalValueTableOverrides {
                kind: Some("uint64".to_string()),
                value: Some("2".to_string()),
            })
        }),
        seller: overrides.seller.unwrap_or_else(|| {
            build_canonical_value_table(CanonicalValueTableOverrides {
                kind: Some("bytes20".to_string()),
                value: Some("0x9999999999999999999999999999999999999999".to_string()),
            })
        }),
        buyer: overrides.buyer.unwrap_or_else(|| {
            build_canonical_value_table(CanonicalValueTableOverrides {
                kind: Some("bytes20".to_string()),
                value: Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
            })
        }),
        expiry: overrides.expiry.unwrap_or(1000),
        purpose: overrides.purpose.unwrap_or(1),
    }
}

#[derive(Default)]
pub struct StatementsTableOverrides {
    pub mint: Option<ContextTable>,
    pub transfer: Option<ContextTable>,
}

pub fn build_statements_table(overrides: StatementsTableOverrides) -> StatementsTable {
    StatementsTable {
        mint: overrides
            .mint
            .unwrap_or_else(|| build_context_table(Default::default())),
        transfer: overrides.transfer.unwrap_or_else(|| {
            build_context_table(ContextTableOverrides {
                purpose: Some(2),
                ..Default::default()
            })
        }),
    }
}

#[derive(Default)]
pub struct IdentitiesTableOverrides {
    pub proof: Option<String>,
    pub mapping: Option<Vec<String>>,
}

pub fn build_identities_table(overrides: IdentitiesTableOverrides) -> IdentitiesTable {
    IdentitiesTable {
        proof: overrides.proof.unwrap_or_else(|| {
            "0x6666666666666666666666666666666666666666666666666666666666666666".to_string()
        }),
        mapping: overrides.mapping.unwrap_or_else(|| {
            vec!["0x7777777777777777777777777777777777777777777777777777777777777777".to_string()]
        }),
    }
}

#[derive(Default)]
pub struct GenerateKindTableOverrides {
    pub count: Option<Option<u32>>,
    pub terms: Option<Option<u32>>,
    pub message_length: Option<Option<usize>>,
}

pub fn build_generate_kind_table(overrides: GenerateKindTableOverrides) -> GenerateKindTable {
    GenerateKindTable {
        count: overrides.count.unwrap_or(Some(2)),
        terms: overrides.terms.unwrap_or(None),
        message_length: overrides.message_length.unwrap_or(None),
    }
}

#[derive(Default)]
pub struct LibraryTableOverrides {
    pub file: Option<String>,
    pub library: Option<String>,
}

pub fn build_library_table(overrides: LibraryTableOverrides) -> LibraryTable {
    LibraryTable {
        file: overrides
            .file
            .unwrap_or_else(|| "Constants.sol".to_string()),
        library: overrides
            .library
            .unwrap_or_else(|| "Bn254Constants".to_string()),
    }
}

#[derive(Default)]
pub struct CurveLibrariesTableOverrides {
    pub constants_library: Option<LibraryTable>,
    pub records_library: Option<LibraryTable>,
}

pub fn build_curve_libraries_table(overrides: CurveLibrariesTableOverrides) -> CurveLibrariesTable {
    CurveLibrariesTable {
        constants_library: overrides
            .constants_library
            .unwrap_or_else(|| build_library_table(Default::default())),
        records_library: overrides.records_library.unwrap_or_else(|| {
            build_library_table(LibraryTableOverrides {
                file: Some("VectorRecords.sol".to_string()),
                library: Some("Bn254VectorRecords".to_string()),
            })
        }),
    }
}

#[derive(Default)]
pub struct GenerateTableOverrides {
    pub kinds: Option<std::collections::BTreeMap<String, GenerateKindTable>>,
    pub members: Option<std::collections::BTreeMap<String, serde_json::Value>>,
}

pub fn build_generate_table(overrides: GenerateTableOverrides) -> GenerateTable {
    GenerateTable {
        kinds: overrides.kinds.unwrap_or_else(|| {
            std::collections::BTreeMap::from([(
                "G1Addition".to_string(),
                build_generate_kind_table(Default::default()),
            )])
        }),
        members: overrides.members.unwrap_or_else(|| {
            std::collections::BTreeMap::from([(
                "solidity".to_string(),
                serde_json::json!({
                    "foundry_root": "contracts/evm",
                    "generated_directory": ["generated"],
                    "compiler_version": "0.8.38",
                    "license": "UNLICENSED",
                    "kinds": {
                        "G1Addition": {
                            "file": "g1_addition.txt",
                            "struct_name": "G1AdditionVector",
                            "decode_function": "decodeG1Addition",
                            "path_constant": "G1_ADDITION_PATH",
                            "constants_library": {
                                "file": "constants-a.sol",
                                "library": "ConstantsA"
                            },
                            "records_library": {
                                "file": "records-a.sol",
                                "library": "RecordsA"
                            }
                        }
                    }
                }),
            )])
        }),
    }
}

#[derive(Default)]
pub struct DestinationTableOverrides {
    pub kind: Option<String>,
    pub path: Option<Option<PathBuf>>,
}

pub fn build_destination_table(overrides: DestinationTableOverrides) -> DestinationTable {
    DestinationTable {
        kind: overrides
            .kind
            .unwrap_or_else(|| "standard_output".to_string()),
        path: overrides.path.unwrap_or(None),
    }
}

#[derive(Default)]
pub struct BenchmarkTableOverrides {
    pub iterations: Option<u32>,
}

pub fn build_benchmark_table(overrides: BenchmarkTableOverrides) -> BenchmarkTable {
    BenchmarkTable {
        iterations: overrides.iterations.unwrap_or(1),
    }
}

#[derive(Default)]
pub struct MeasurementTableOverrides {
    pub iterations: Option<u32>,
    pub conditions: Option<String>,
}

pub fn build_measurement_table(overrides: MeasurementTableOverrides) -> MeasurementTable {
    MeasurementTable {
        iterations: overrides.iterations.unwrap_or(1),
        conditions: overrides
            .conditions
            .unwrap_or_else(|| "conditions-a".to_string()),
    }
}

#[derive(Default)]
pub struct AdjustmentTableOverrides {
    pub piece_group_size: Option<Option<u32>>,
    pub primary_curve: Option<Option<String>>,
}

pub fn build_adjustment_table(overrides: AdjustmentTableOverrides) -> AdjustmentTable {
    AdjustmentTable {
        piece_group_size: overrides.piece_group_size.unwrap_or(None),
        primary_curve: overrides.primary_curve.unwrap_or(None),
    }
}

#[derive(Default)]
pub struct ReportTableOverrides {
    pub destinations: Option<Vec<DestinationTable>>,
    pub piece_group_size: Option<u32>,
    pub primary_curve: Option<String>,
    pub adjustment: Option<Option<AdjustmentTable>>,
}

pub fn build_report_table(overrides: ReportTableOverrides) -> ReportTable {
    ReportTable {
        destinations: overrides
            .destinations
            .unwrap_or_else(|| vec![build_destination_table(Default::default())]),
        piece_group_size: overrides.piece_group_size.unwrap_or(16384),
        primary_curve: overrides
            .primary_curve
            .unwrap_or_else(|| "bls12381".to_string()),
        adjustment: overrides.adjustment.unwrap_or(None),
    }
}

#[derive(Default)]
pub struct OutputTableOverrides {
    pub destinations: Option<Vec<DestinationTable>>,
}

pub fn build_output_table(overrides: OutputTableOverrides) -> OutputTable {
    OutputTable {
        destinations: overrides
            .destinations
            .unwrap_or_else(|| vec![build_destination_table(Default::default())]),
    }
}

#[derive(Default)]
pub struct ConfigDocumentOverrides {
    pub selections: Option<SelectionsTable>,
    pub chain: Option<ChainTable>,
    pub generate: Option<GenerateTable>,
    pub deployment_records: Option<DeploymentRecordsTable>,
    pub statements: Option<StatementsTable>,
    pub identities: Option<IdentitiesTable>,
    pub benchmark: Option<BenchmarkTable>,
    pub measurement: Option<MeasurementTable>,
    pub report: Option<ReportTable>,
    pub output: Option<OutputTable>,
}

pub fn build_config_document(overrides: ConfigDocumentOverrides) -> ConfigDocument {
    ConfigDocument {
        selections: overrides
            .selections
            .unwrap_or_else(|| build_selections_table(Default::default())),
        chain: overrides
            .chain
            .unwrap_or_else(|| build_chain_table(Default::default())),
        generate: overrides
            .generate
            .unwrap_or_else(|| build_generate_table(Default::default())),
        deployment_records: overrides
            .deployment_records
            .unwrap_or_else(std::collections::BTreeMap::new),
        statements: overrides
            .statements
            .unwrap_or_else(|| build_statements_table(Default::default())),
        identities: overrides
            .identities
            .unwrap_or_else(|| build_identities_table(Default::default())),
        benchmark: overrides
            .benchmark
            .unwrap_or_else(|| build_benchmark_table(Default::default())),
        measurement: overrides
            .measurement
            .unwrap_or_else(|| build_measurement_table(Default::default())),
        report: overrides
            .report
            .unwrap_or_else(|| build_report_table(Default::default())),
        output: overrides
            .output
            .unwrap_or_else(|| build_output_table(Default::default())),
    }
}

#[derive(Default)]
pub struct ConfigArgumentsOverrides {
    pub config: Option<Vec<PathBuf>>,
    pub set: Option<Vec<String>>,
}

pub fn build_config_arguments(overrides: ConfigArgumentsOverrides) -> ConfigArguments {
    ConfigArguments {
        config: overrides.config.unwrap_or_default(),
        set: overrides.set.unwrap_or_default(),
    }
}

#[derive(Default)]
pub struct LayersDepsOverrides;

pub fn build_layers_deps(_overrides: LayersDepsOverrides) -> LayersDeps {
    LayersDeps
}

#[derive(Default)]
pub struct LayersParamsOverrides {
    pub arguments: Option<Vec<OsString>>,
}

pub fn build_layers_params(overrides: LayersParamsOverrides) -> LayersParams {
    LayersParams {
        arguments: overrides
            .arguments
            .unwrap_or_else(|| vec![OsString::from("harness-crypto")]),
    }
}

#[derive(Default)]
pub struct LayersPayloadOverrides {
    pub defaults: Option<String>,
}

pub fn build_layers_payload(overrides: LayersPayloadOverrides) -> LayersPayload {
    LayersPayload {
        defaults: overrides
            .defaults
            .unwrap_or_else(|| LAYERS_DEFAULTS_TEXT.to_string()),
    }
}

#[derive(Default)]
pub struct LayersSuccessReturnOverrides {
    pub document: Option<ConfigDocument>,
}

pub fn build_layers_success_return(overrides: LayersSuccessReturnOverrides) -> LayersSuccessReturn {
    LayersSuccessReturn {
        document: overrides
            .document
            .unwrap_or_else(|| build_config_document(Default::default())),
    }
}

pub fn mock_layers(
    _deps: &LayersDeps,
    _params: LayersParams,
    _payload: LayersPayload,
) -> LayersReturn {
    let _: LayersFn = mock_layers;
    Ok(build_layers_success_return(Default::default()))
}
