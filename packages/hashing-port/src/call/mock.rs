//! Reusable `test-support` owned production-surface builders and standalone function mock for [`super`], mocking zero
//! symbols imported from sibling or upstream folders.

use std::collections::BTreeMap;

use crate::declaration::{
    HashingIdentifier, HashingMemberDeclaration, HashingStagePlanParams,
    build_hashing_member_declaration, build_hashing_output, build_hashing_stage_plan_params,
};
use crate::port::{HashingPortPayload, SharedHashingPort};

use super::interface::{HashingCallDeps, HashingCallMember, HashingCallParams, HashingCallReturn};

/// Optional field overrides for [`build_hashing_call_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingCallMemberOverrides {
    /// Optional replacement [`HashingMemberDeclaration`].
    pub declaration: Option<HashingMemberDeclaration>,
}

/// Builds a valid [`HashingCallMember`] pairing handed `port` with [`build_hashing_member_declaration`] defaults.
#[must_use]
pub fn build_hashing_call_member(
    port: SharedHashingPort,
    overrides: HashingCallMemberOverrides,
) -> HashingCallMember {
    HashingCallMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_hashing_member_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_hashing_call_deps`].
#[derive(Clone, Debug, Default)]
pub struct HashingCallDepsOverrides {
    /// Optional replacement canonically ordered `members` map.
    pub members: Option<BTreeMap<HashingIdentifier, HashingCallMember>>,
}

/// Builds a valid [`HashingCallDeps`] defaulting `members` to an empty canonically ordered [`BTreeMap`].
#[must_use]
pub fn build_hashing_call_deps(overrides: HashingCallDepsOverrides) -> HashingCallDeps {
    HashingCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_hashing_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingCallParamsOverrides {
    /// Optional replacement [`HashingIdentifier`].
    pub identifier: Option<HashingIdentifier>,
    /// Optional replacement [`HashingStagePlanParams`].
    pub plan_params: Option<HashingStagePlanParams>,
}

/// Builds a valid [`HashingCallParams`] defaulting to [`HashingIdentifier::CtMerkle`] and
/// [`build_hashing_stage_plan_params`].
#[must_use]
pub fn build_hashing_call_params(overrides: HashingCallParamsOverrides) -> HashingCallParams {
    HashingCallParams {
        identifier: overrides.identifier.unwrap_or(HashingIdentifier::CtMerkle),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_hashing_stage_plan_params(Default::default())),
    }
}

/// Production-typed standalone function mock implementing [`super::HashingCallFn`].
pub fn mock_call_hashing(
    _deps: &HashingCallDeps,
    _params: HashingCallParams,
    _payload: HashingPortPayload,
) -> HashingCallReturn {
    Ok(build_hashing_output(Default::default()))
}
