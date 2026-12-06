#![allow(dead_code, clippy::too_many_arguments)]

use std::collections::BTreeMap;

use super::super::layers::provides::{
    GenerateKindTableOverrides, GenerateTable, GenerateTableOverrides, build_generate_kind_table,
    build_generate_table,
};
use super::interface::{
    AdmitGenerateDeps, AdmitGenerateFn, AdmitGenerateParams, AdmitGeneratePayload,
    AdmitGenerateReturn, AdmitGenerateSuccessReturn, AdmittedGenerate,
};
use crate::generate::provides::{
    AdmitGenerateSelectionFn, GENERATE_CONCRETES, GenerateConcrete, GenerateConcreteOverrides,
    GenerateSelection, VectorCountConstructorParamsOverrides, VectorKind, VectorKindConfiguration,
    VectorKindQuantities, build_generate_concrete, build_vector_count,
};

#[derive(Default)]
pub struct AdmittedGenerateOverrides {
    pub concrete: Option<GenerateSelection>,
    pub identifier: Option<GenerateConcrete>,
    pub kinds: Option<Vec<VectorKindConfiguration>>,
}

pub fn build_admitted_generate(overrides: AdmittedGenerateOverrides) -> AdmittedGenerate {
    AdmittedGenerate {
        concrete: overrides.concrete.unwrap_or_else(|| {
            build_generate_concrete(GENERATE_CONCRETES[0], GenerateConcreteOverrides)
        }),
        identifier: overrides.identifier.unwrap_or(GENERATE_CONCRETES[0]),
        kinds: overrides.kinds.unwrap_or_else(|| {
            vec![VectorKindConfiguration {
                kind: VectorKind::G1Addition,
                quantities: VectorKindQuantities {
                    count: Some(build_vector_count(VectorCountConstructorParamsOverrides {
                        count: Some(2),
                    })),
                    terms: None,
                    message_length: None,
                },
            }]
        }),
    }
}

#[derive(Default)]
pub struct AdmitGenerateDepsOverrides;

pub fn build_admit_generate_deps(
    admit_generate_selection: AdmitGenerateSelectionFn,
    _overrides: AdmitGenerateDepsOverrides,
) -> AdmitGenerateDeps {
    AdmitGenerateDeps {
        admit_generate_selection,
    }
}

#[derive(Default)]
pub struct AdmitGenerateParamsOverrides;

pub fn build_admit_generate_params(
    _overrides: AdmitGenerateParamsOverrides,
) -> AdmitGenerateParams {
    AdmitGenerateParams
}

#[derive(Default)]
pub struct AdmitGeneratePayloadOverrides {
    pub selection: Option<String>,
    pub generate: Option<GenerateTable>,
}

pub fn build_admit_generate_payload(
    overrides: AdmitGeneratePayloadOverrides,
) -> AdmitGeneratePayload {
    let selection = GENERATE_CONCRETES[0].name().to_string();
    AdmitGeneratePayload {
        selection: overrides.selection.unwrap_or_else(|| selection.clone()),
        generate: overrides.generate.unwrap_or_else(|| {
            build_generate_table(GenerateTableOverrides {
                kinds: Some(BTreeMap::from([(
                    VectorKind::G1Addition.name().to_string(),
                    build_generate_kind_table(GenerateKindTableOverrides {
                        count: Some(Some(2)),
                        terms: Some(None),
                        message_length: Some(None),
                    }),
                )])),
                members: Some(BTreeMap::from([(
                    GENERATE_CONCRETES[0].name().to_string(),
                    serde_json::json!({}),
                )])),
            })
        }),
    }
}

#[derive(Default)]
pub struct AdmitGenerateSuccessReturnOverrides {
    pub admitted: Option<AdmittedGenerate>,
}

pub fn build_admit_generate_success_return(
    overrides: AdmitGenerateSuccessReturnOverrides,
) -> AdmitGenerateSuccessReturn {
    AdmitGenerateSuccessReturn {
        admitted: overrides
            .admitted
            .unwrap_or_else(|| build_admitted_generate(Default::default())),
    }
}

pub fn mock_admit_generate(
    _deps: &AdmitGenerateDeps,
    _params: AdmitGenerateParams,
    _payload: AdmitGeneratePayload,
) -> AdmitGenerateReturn {
    let _: AdmitGenerateFn = mock_admit_generate;
    Ok(build_admit_generate_success_return(Default::default()))
}
