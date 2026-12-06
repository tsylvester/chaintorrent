use clap::{ArgAction, Parser};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Parser, Clone, Debug, PartialEq, Eq)]
#[command(name = "harness-crypto")]
pub struct ConfigArguments {
    #[arg(long = "config", value_name = "PATH", action = ArgAction::Append)]
    pub config: Vec<PathBuf>,
    #[arg(long = "set", value_name = "KEY=VALUE", action = ArgAction::Append)]
    pub set: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalValueTable {
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurveTable {
    pub label: String,
    pub pairing_concrete: String,
    pub target_group_encoding: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkConcreteTable {
    pub pairing_concrete: String,
    pub target_group_encoding: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionsTable {
    pub random_source: String,
    pub hash_to_scalar: String,
    pub chain_forms: String,
    pub chain_forms_identifier: String,
    pub chain: String,
    pub kem: String,
    pub key_agreement: String,
    pub delivery_proof: String,
    pub generate: String,
    pub verifier: String,
    pub identity_scope: String,
    pub envelope_algebra: String,
    pub delivery_statement_version: String,
    pub pairing_concretes: Option<Vec<String>>,
    pub target_group_encodings: Option<Vec<String>>,
    pub encodings: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainTable {
    pub members: BTreeMap<String, serde_json::Value>,
}

pub type DeploymentRecordsTable = BTreeMap<String, BTreeMap<String, CanonicalValueTable>>;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkProfileTable {
    pub chain_identifier: CanonicalValueTable,
    pub entitlement_contract: CanonicalValueTable,
    pub deployment_records: BTreeMap<String, CanonicalValueTable>,
    pub gas_price_oracle: CanonicalValueTable,
    pub verifier_endpoint: String,
    pub precompile_encodings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextTable {
    pub suite_identifier: String,
    pub suite_version: u32,
    pub asset_root: String,
    pub parameter_set_identifier: String,
    pub source_entitlement: CanonicalValueTable,
    pub target_entitlement: CanonicalValueTable,
    pub old_interval: CanonicalValueTable,
    pub new_interval: CanonicalValueTable,
    pub seller: CanonicalValueTable,
    pub buyer: CanonicalValueTable,
    pub expiry: u64,
    pub purpose: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementsTable {
    pub mint: ContextTable,
    pub transfer: ContextTable,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitiesTable {
    pub proof: String,
    pub mapping: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateKindTable {
    pub count: Option<u32>,
    pub terms: Option<u32>,
    pub message_length: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryTable {
    pub file: String,
    pub library: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurveLibrariesTable {
    pub constants_library: LibraryTable,
    pub records_library: LibraryTable,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateTable {
    pub kinds: BTreeMap<String, GenerateKindTable>,
    pub members: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationTable {
    pub kind: String,
    pub path: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkTable {
    pub iterations: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementTable {
    pub iterations: u32,
    pub conditions: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdjustmentTable {
    pub piece_group_size: Option<u32>,
    pub primary_curve: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportTable {
    pub destinations: Vec<DestinationTable>,
    pub piece_group_size: u32,
    pub primary_curve: String,
    pub adjustment: Option<AdjustmentTable>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputTable {
    pub destinations: Vec<DestinationTable>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDocument {
    pub selections: SelectionsTable,
    pub chain: ChainTable,
    pub generate: GenerateTable,
    pub deployment_records: DeploymentRecordsTable,
    pub statements: StatementsTable,
    pub identities: IdentitiesTable,
    pub benchmark: BenchmarkTable,
    pub measurement: MeasurementTable,
    pub report: ReportTable,
    pub output: OutputTable,
}

#[derive(Clone, Copy, Debug)]
pub struct LayersDeps;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayersParams {
    pub arguments: Vec<OsString>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayersPayload {
    pub defaults: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayersSuccessReturn {
    pub document: ConfigDocument,
}

#[derive(Debug)]
pub enum LayersErrorReturn {
    Arguments(clap::Error),
    Defaults(toml::de::Error),
    File {
        path: PathBuf,
        error: std::io::Error,
    },
    FileDocument {
        path: PathBuf,
        error: toml::de::Error,
    },
    MalformedAssignment {
        assignment: String,
    },
    Assignment {
        assignment: String,
        error: toml::de::Error,
    },
    Document(toml::de::Error),
}

pub type LayersReturn = Result<LayersSuccessReturn, LayersErrorReturn>;

pub type LayersFn = fn(&LayersDeps, LayersParams, LayersPayload) -> LayersReturn;
