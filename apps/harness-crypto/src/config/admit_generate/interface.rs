use super::super::layers::provides::GenerateTable;
use crate::generate::provides::{
    AdmitGenerateSelectionErrorReturn, AdmitGenerateSelectionFn, GenerateConcrete,
    GenerateSelection, MsmTermCountTryNewErrorReturn, VectorCountTryNewErrorReturn, VectorKind,
    VectorKindConfiguration, admit_generate_selection,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedGenerate {
    pub concrete: GenerateSelection,
    pub identifier: GenerateConcrete,
    pub kinds: Vec<VectorKindConfiguration>,
}

#[derive(Clone, Copy, Debug)]
pub struct AdmitGenerateDeps {
    pub admit_generate_selection: AdmitGenerateSelectionFn,
}

pub const ADMIT_GENERATE_DEPS: AdmitGenerateDeps = AdmitGenerateDeps {
    admit_generate_selection,
};

#[derive(Clone, Copy, Debug)]
pub struct AdmitGenerateParams;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitGeneratePayload {
    pub selection: String,
    pub generate: GenerateTable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitGenerateSuccessReturn {
    pub admitted: AdmittedGenerate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitGenerateErrorReturn {
    Generate {
        text: String,
    },
    GenerateSelection(AdmitGenerateSelectionErrorReturn),
    Kind {
        text: String,
    },
    Count {
        kind: VectorKind,
        error: VectorCountTryNewErrorReturn,
    },
    Terms {
        kind: VectorKind,
        error: MsmTermCountTryNewErrorReturn,
    },
}

pub type AdmitGenerateReturn = Result<AdmitGenerateSuccessReturn, AdmitGenerateErrorReturn>;

pub type AdmitGenerateFn =
    fn(&AdmitGenerateDeps, AdmitGenerateParams, AdmitGeneratePayload) -> AdmitGenerateReturn;
