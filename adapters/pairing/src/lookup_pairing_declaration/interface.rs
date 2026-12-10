use core::convert::Infallible;

use crate::factory::provides::{PairingConcrete, PairingDeclaration};

pub struct LookupPairingDeclarationDeps;

pub struct LookupPairingDeclarationParams {
    pub concrete: PairingConcrete,
}

pub struct LookupPairingDeclarationPayload;

pub struct LookupPairingDeclarationSuccessReturn {
    pub declaration: PairingDeclaration,
}

pub type LookupPairingDeclarationReturn = Result<LookupPairingDeclarationSuccessReturn, Infallible>;

pub type LookupPairingDeclarationFn = fn(
    &LookupPairingDeclarationDeps,
    LookupPairingDeclarationParams,
    LookupPairingDeclarationPayload,
) -> LookupPairingDeclarationReturn;

pub trait ILookupPairingDeclarationAdapter {
    fn lookup_pairing_declaration(
        &self,
        params: LookupPairingDeclarationParams,
        payload: LookupPairingDeclarationPayload,
    ) -> LookupPairingDeclarationReturn;
}

pub struct LookupPairingDeclarationAdapter;

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockILookupPairingDeclarationAdapterFailureMode {
    NoFailure,
    ByCurve,
}
