#![allow(dead_code, clippy::too_many_arguments)]

use super::interface::{
    LookupPairingDeclarationDeps, LookupPairingDeclarationParams, LookupPairingDeclarationPayload,
    LookupPairingDeclarationReturn, LookupPairingDeclarationSuccessReturn,
};
use crate::factory::provides::{
    PairingConcrete, PairingDeclaration, PairingDeclarationOverrides, build_pairing_declaration,
};

#[derive(Default)]
pub struct LookupPairingDeclarationDepsOverrides;

pub fn build_lookup_pairing_declaration_deps(
    _overrides: LookupPairingDeclarationDepsOverrides,
) -> LookupPairingDeclarationDeps {
    LookupPairingDeclarationDeps
}

#[derive(Default)]
pub struct LookupPairingDeclarationParamsOverrides {
    pub concrete: Option<PairingConcrete>,
}

pub fn build_lookup_pairing_declaration_params(
    overrides: LookupPairingDeclarationParamsOverrides,
) -> LookupPairingDeclarationParams {
    LookupPairingDeclarationParams {
        concrete: overrides.concrete.unwrap_or(PairingConcrete::Bn254Arkworks),
    }
}

#[derive(Default)]
pub struct LookupPairingDeclarationPayloadOverrides;

pub fn build_lookup_pairing_declaration_payload(
    _overrides: LookupPairingDeclarationPayloadOverrides,
) -> LookupPairingDeclarationPayload {
    LookupPairingDeclarationPayload
}

#[derive(Default)]
pub struct LookupPairingDeclarationSuccessReturnOverrides {
    pub declaration: Option<PairingDeclaration>,
}

pub fn build_lookup_pairing_declaration_success_return(
    overrides: LookupPairingDeclarationSuccessReturnOverrides,
) -> LookupPairingDeclarationSuccessReturn {
    LookupPairingDeclarationSuccessReturn {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_pairing_declaration(PairingDeclarationOverrides::default())),
    }
}

pub fn mock_lookup_pairing_declaration(
    _deps: &LookupPairingDeclarationDeps,
    _params: LookupPairingDeclarationParams,
    _payload: LookupPairingDeclarationPayload,
) -> LookupPairingDeclarationReturn {
    Ok(build_lookup_pairing_declaration_success_return(
        Default::default(),
    ))
}

pub struct MockILookupPairingDeclarationAdapter {
    failure_mode: super::interface::MockILookupPairingDeclarationAdapterFailureMode,
}

#[derive(Default)]
pub struct MockILookupPairingDeclarationAdapterOverrides {
    pub failure_mode: Option<super::interface::MockILookupPairingDeclarationAdapterFailureMode>,
}

pub fn build_mock_i_lookup_pairing_declaration_adapter(
    overrides: MockILookupPairingDeclarationAdapterOverrides,
) -> MockILookupPairingDeclarationAdapter {
    MockILookupPairingDeclarationAdapter {
        failure_mode: overrides.failure_mode.unwrap_or(
            super::interface::MockILookupPairingDeclarationAdapterFailureMode::NoFailure,
        ),
    }
}

impl super::interface::ILookupPairingDeclarationAdapter for MockILookupPairingDeclarationAdapter {
    fn lookup_pairing_declaration(
        &self,
        params: LookupPairingDeclarationParams,
        payload: LookupPairingDeclarationPayload,
    ) -> LookupPairingDeclarationReturn {
        match self.failure_mode {
            super::interface::MockILookupPairingDeclarationAdapterFailureMode::NoFailure => {
                mock_lookup_pairing_declaration(&LookupPairingDeclarationDeps, params, payload)
            }
            super::interface::MockILookupPairingDeclarationAdapterFailureMode::ByCurve => {
                let (curve, target_group_encoding, precompile_encoding) = match params.concrete {
                    PairingConcrete::Bls12381Arkworks | PairingConcrete::Bls12381Halo2curves => (
                        crate::factory::provides::PairingCurve::Bls12381,
                        crate::factory::provides::TargetGroupEncodingIdentifier::Bls12381V1,
                        crate::factory::provides::PrecompileEncoding::Eip2537,
                    ),
                    _ => (
                        crate::factory::provides::PairingCurve::Bn254,
                        crate::factory::provides::TargetGroupEncodingIdentifier::Bn254V1,
                        crate::factory::provides::PrecompileEncoding::Eip196Eip197,
                    ),
                };
                Ok(build_lookup_pairing_declaration_success_return(
                    LookupPairingDeclarationSuccessReturnOverrides {
                        declaration: Some(build_pairing_declaration(PairingDeclarationOverrides {
                            concrete: Some(params.concrete),
                            curve: Some(curve),
                            target_group_encoding: Some(target_group_encoding),
                            precompile_encoding: Some(precompile_encoding),
                            ..Default::default()
                        })),
                    },
                ))
            }
        }
    }
}
