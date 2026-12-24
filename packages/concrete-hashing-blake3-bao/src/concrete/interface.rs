//! Post-fold standalone four-slot constructor signature types and private synchronous
//! `IHashingPort` concrete struct for [`super`].

use std::fmt::{Debug, Formatter};

use hashing_port::call::HashingCallMember;
use hashing_port::declaration::{HashingDeclarationError, HashingMemberDeclaration, HashingOutput};

use crate::error::Blake3BaoError;
use crate::settings::Blake3BaoSettings;

/// Fieldless collaborator slot for [`super::construct_blake3_bao_hashing`] holding zero injected
/// ports or inner family calls because `HashingIdentifier::Blake3Bao` declares empty
/// `inner_selections` over uninhabited `HashingInnerSelection`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConstructBlake3BaoHashingDeps {}

/// Fieldless trusted parameter slot for [`super::construct_blake3_bao_hashing`] because member
/// identity, commitment scheme, security tier, Option C1 capability slices, and capacity ceilings
/// are statically fixed by [`crate::declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConstructBlake3BaoHashingParams {}

/// Trusted payload slot for [`super::construct_blake3_bao_hashing`] requiring an already-admitted
/// [`Blake3BaoSettings`] token (omitting `Default` to prove pre-fold zero-setting admission ran).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConstructBlake3BaoHashingPayload {
    /// Pre-fold admitted zero-setting configuration token fixed to
    /// [`hashing_port::declaration::HashingIdentifier::Blake3Bao`].
    pub settings: Blake3BaoSettings,
}

/// Success arm returned by [`super::construct_blake3_bao_hashing`] carrying the constructed
/// [`HashingCallMember`] (`declaration` + `SharedHashingPort`), formatting metadata-only `Debug`.
#[derive(Clone)]
pub struct ConstructBlake3BaoHashingSuccessReturn {
    /// Constructed `hashing-port` member pairing `Blake3Bao`'s static declaration beside its
    /// thread-safe dynamically dispatched `SharedHashingPort`.
    pub member: HashingCallMember,
}

impl Debug for ConstructBlake3BaoHashingSuccessReturn {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConstructBlake3BaoHashingSuccessReturn")
            .field("member", &self.member)
            .finish()
    }
}

/// Error arm alias returned by [`super::construct_blake3_bao_hashing`], propagating
/// [`crate::declaration::blake3_bao_declaration`]'s typed [`HashingDeclarationError`] intact.
pub type ConstructBlake3BaoHashingErrorReturn = HashingDeclarationError;

/// Two-arm return alias for [`super::construct_blake3_bao_hashing`].
pub type ConstructBlake3BaoHashingReturn =
    Result<ConstructBlake3BaoHashingSuccessReturn, ConstructBlake3BaoHashingErrorReturn>;

/// Standalone four-slot post-fold constructor function-pointer signature for
/// [`super::construct_blake3_bao_hashing`].
pub type ConstructBlake3BaoHashingFn = fn(
    &ConstructBlake3BaoHashingDeps,
    ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingPayload,
) -> ConstructBlake3BaoHashingReturn;

/// Private synchronous `IHashingPort` concrete implementation for `HashingIdentifier::Blake3Bao`
/// (`CommitmentSchemeId::Blake3Bao1k`, `HashingSecurityTier::Classical128`), hidden behind
/// `SharedHashingPort` inside [`HashingCallMember`].
#[derive(Clone)]
pub(super) struct Blake3BaoHashingConcrete {
    pub(super) declaration: HashingMemberDeclaration,
}

impl Debug for Blake3BaoHashingConcrete {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Blake3BaoHashingConcrete")
            .field("declaration", &self.declaration)
            .finish()
    }
}

/// Private two-arm return alias for internal concrete operation handlers.
pub(super) type ConcreteOperationReturn = Result<HashingOutput, Blake3BaoError>;
