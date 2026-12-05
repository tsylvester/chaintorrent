use core::convert::Infallible;

use super::super::factory::provides::{VerifierConcrete, VerifierConcreteKind};
use super::super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationFn, lookup_verifier_declaration,
};

#[derive(Clone, Copy)]
pub struct AdmitVerifierSelectionDeps {
    pub lookup_verifier_declaration: LookupVerifierDeclarationFn,
}

pub const ADMIT_VERIFIER_SELECTION_DEPS: AdmitVerifierSelectionDeps = AdmitVerifierSelectionDeps {
    lookup_verifier_declaration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitVerifierSelectionParams {
    pub identifier: VerifierConcreteKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitVerifierSelectionSuccessReturn {
    pub selection: VerifierConcrete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitVerifierSelectionErrorReturn {
    LookupVerifierDeclaration(Infallible),
    UnexpectedSettings { member: VerifierConcreteKind },
}

pub type AdmitVerifierSelectionReturn =
    Result<AdmitVerifierSelectionSuccessReturn, AdmitVerifierSelectionErrorReturn>;

pub type AdmitVerifierSelectionFn = fn(
    &AdmitVerifierSelectionDeps,
    AdmitVerifierSelectionParams,
    serde_json::Value,
) -> AdmitVerifierSelectionReturn;
