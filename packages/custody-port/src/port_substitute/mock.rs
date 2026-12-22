//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and production-typed function mock re-exports for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::declaration::{
    CustodyMemberDeclaration, CustodyMemberDeclarationOverrides, MIN_CUSTODY_KEY_GENERATION,
    build_custody_member_declaration,
};

use super::interface::{
    CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES, CustodyPortSubstitute,
    CustodyPortSubstituteConstructorParams, CustodySubstituteFromFactoryParams,
    CustodySubstituteSnapshot, CustodySubstituteState, CustodySubstituteStateTransitioned,
    CustodySubstituteSubjectFactory, CustodySubstituteSubjectFactoryConstructorParams,
    InspectCustodySubstituteSnapshotParams, InspectCustodySubstituteSnapshotPayload,
    TransitionCustodySubstituteStateParams, TransitionCustodySubstituteStatePayload,
};

pub use super::mock_contract::{
    CustodyPortContractDepsOverrides, CustodyPortContractParamsOverrides,
    CustodyPortContractPayloadOverrides, CustodyPortContractReportOverrides,
    PrepareCustodyPortContractSubjectParamsOverrides,
    PrepareCustodyPortContractSubjectPayloadOverrides, PreparedCustodyPortContractSubjectOverrides,
    SetCustodyContractFaultStateParamsOverrides, SetCustodyContractFaultStatePayloadOverrides,
    build_custody_port_contract_deps, build_custody_port_contract_params,
    build_custody_port_contract_payload, build_custody_port_contract_report,
    build_prepare_custody_port_contract_subject_params,
    build_prepare_custody_port_contract_subject_payload,
    build_prepared_custody_port_contract_subject, build_set_custody_contract_fault_state_params,
    build_set_custody_contract_fault_state_payload, mock_run_custody_port_contract,
};

pub(super) const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_WRAPPING_KEY_FILL_BYTE: u8 = 0x5A_u8;

pub(super) fn build_default_wrapping_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_WRAPPING_KEY_FILL_BYTE;
            CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES
        ]),
    })
}

/// Optional field overrides for [`build_custody_port_substitute_constructor_params`] and [`build_custody_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`CustodyMemberDeclaration`].
    pub declaration: Option<CustodyMemberDeclaration>,
    /// Optional replacement initial [`CustodySubstituteState`].
    pub initial_state: Option<CustodySubstituteState>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub wrapping_key: Option<SecretWrapper>,
}

/// Builds valid [`CustodyPortSubstituteConstructorParams`].
#[must_use]
pub fn build_custody_port_substitute_constructor_params(
    overrides: CustodyPortSubstituteConstructorParamsOverrides,
) -> CustodyPortSubstituteConstructorParams {
    CustodyPortSubstituteConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_custody_member_declaration(CustodyMemberDeclarationOverrides::default())
        }),
        initial_state: overrides
            .initial_state
            .unwrap_or(CustodySubstituteState::Healthy),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        wrapping_key: overrides
            .wrapping_key
            .unwrap_or_else(build_default_wrapping_key),
    }
}

/// Builds a real stateful [`CustodyPortSubstitute`] from valid overrides.
#[must_use]
pub fn build_custody_port_substitute(
    overrides: CustodyPortSubstituteConstructorParamsOverrides,
) -> CustodyPortSubstitute {
    let params = build_custody_port_substitute_constructor_params(overrides);
    match CustodyPortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => {
            let factory = build_custody_substitute_subject_factory(
                CustodySubstituteSubjectFactoryConstructorParamsOverrides::default(),
            );
            CustodyPortSubstitute::from_subject_factory(CustodySubstituteFromFactoryParams {
                initial_unix_millis: factory.default_initial_nonzero_unix_millis(),
                factory,
                initial_state: CustodySubstituteState::Healthy,
            })
        }
    }
}

/// Optional field overrides for [`build_custody_substitute_subject_factory_constructor_params`] and [`build_custody_substitute_subject_factory`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodySubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement [`CustodyMemberDeclaration`].
    pub declaration: Option<CustodyMemberDeclaration>,
    /// Optional replacement `default_initial_unix_millis`.
    pub default_initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub wrapping_key: Option<SecretWrapper>,
}

/// Builds valid [`CustodySubstituteSubjectFactoryConstructorParams`].
#[must_use]
pub fn build_custody_substitute_subject_factory_constructor_params(
    overrides: CustodySubstituteSubjectFactoryConstructorParamsOverrides,
) -> CustodySubstituteSubjectFactoryConstructorParams {
    CustodySubstituteSubjectFactoryConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_custody_member_declaration(CustodyMemberDeclarationOverrides::default())
        }),
        default_initial_unix_millis: overrides
            .default_initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        wrapping_key: overrides
            .wrapping_key
            .unwrap_or_else(build_default_wrapping_key),
    }
}

/// Builds a real validated [`CustodySubstituteSubjectFactory`] from valid overrides.
#[must_use]
pub fn build_custody_substitute_subject_factory(
    overrides: CustodySubstituteSubjectFactoryConstructorParamsOverrides,
) -> CustodySubstituteSubjectFactory {
    let params = build_custody_substitute_subject_factory_constructor_params(overrides);
    match CustodySubstituteSubjectFactory::try_new(params) {
        Ok(factory) => factory,
        Err(_) => CustodySubstituteSubjectFactory {
            declaration: build_custody_member_declaration(
                CustodyMemberDeclarationOverrides::default(),
            ),
            default_initial_unix_millis: NonZeroU64::MIN,
            wrapping_key: build_default_wrapping_key(),
        },
    }
}

/// Optional field overrides for [`build_custody_substitute_from_factory_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodySubstituteFromFactoryParamsOverrides {
    /// Optional replacement validated [`CustodySubstituteSubjectFactory`].
    pub factory: Option<CustodySubstituteSubjectFactory>,
    /// Optional replacement initial [`CustodySubstituteState`].
    pub initial_state: Option<CustodySubstituteState>,
    /// Optional replacement nonzero `initial_unix_millis`.
    pub initial_unix_millis: Option<NonZeroU64>,
}

/// Builds valid [`CustodySubstituteFromFactoryParams`].
#[must_use]
pub fn build_custody_substitute_from_factory_params(
    overrides: CustodySubstituteFromFactoryParamsOverrides,
) -> CustodySubstituteFromFactoryParams {
    let factory = overrides.factory.unwrap_or_else(|| {
        build_custody_substitute_subject_factory(
            CustodySubstituteSubjectFactoryConstructorParamsOverrides::default(),
        )
    });
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or_else(|| factory.default_initial_nonzero_unix_millis());
    CustodySubstituteFromFactoryParams {
        factory,
        initial_state: overrides
            .initial_state
            .unwrap_or(CustodySubstituteState::Healthy),
        initial_unix_millis,
    }
}

/// Optional field overrides for [`build_transition_custody_substitute_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionCustodySubstituteStateParamsOverrides {
    /// Optional replacement target [`CustodySubstituteState`].
    pub target_state: Option<CustodySubstituteState>,
}

/// Builds valid [`TransitionCustodySubstituteStateParams`].
#[must_use]
pub const fn build_transition_custody_substitute_state_params(
    overrides: TransitionCustodySubstituteStateParamsOverrides,
) -> TransitionCustodySubstituteStateParams {
    TransitionCustodySubstituteStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => CustodySubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_transition_custody_substitute_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionCustodySubstituteStatePayloadOverrides;

/// Builds valid [`TransitionCustodySubstituteStatePayload`].
#[must_use]
pub const fn build_transition_custody_substitute_state_payload(
    _overrides: TransitionCustodySubstituteStatePayloadOverrides,
) -> TransitionCustodySubstituteStatePayload {
    TransitionCustodySubstituteStatePayload
}

/// Optional field overrides for [`build_custody_substitute_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CustodySubstituteStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<CustodySubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<CustodySubstituteState>,
}

/// Builds valid [`CustodySubstituteStateTransitioned`].
#[must_use]
pub const fn build_custody_substitute_state_transitioned(
    overrides: CustodySubstituteStateTransitionedOverrides,
) -> CustodySubstituteStateTransitioned {
    CustodySubstituteStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => CustodySubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => CustodySubstituteState::LockedKeyring,
        },
    }
}

/// Optional field overrides for [`build_inspect_custody_substitute_snapshot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectCustodySubstituteSnapshotParamsOverrides;

/// Builds valid [`InspectCustodySubstituteSnapshotParams`].
#[must_use]
pub const fn build_inspect_custody_substitute_snapshot_params(
    _overrides: InspectCustodySubstituteSnapshotParamsOverrides,
) -> InspectCustodySubstituteSnapshotParams {
    InspectCustodySubstituteSnapshotParams
}

/// Optional field overrides for [`build_inspect_custody_substitute_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectCustodySubstituteSnapshotPayloadOverrides;

/// Builds valid [`InspectCustodySubstituteSnapshotPayload`].
#[must_use]
pub const fn build_inspect_custody_substitute_snapshot_payload(
    _overrides: InspectCustodySubstituteSnapshotPayloadOverrides,
) -> InspectCustodySubstituteSnapshotPayload {
    InspectCustodySubstituteSnapshotPayload
}

/// Optional field overrides for [`build_custody_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodySubstituteSnapshotOverrides {
    /// Optional replacement [`CustodyMemberDeclaration`].
    pub declaration: Option<CustodyMemberDeclaration>,
    /// Optional replacement `active_state`.
    pub active_state: Option<CustodySubstituteState>,
    /// Optional replacement `active_wrapping_key_generation`.
    pub active_wrapping_key_generation: Option<u64>,
    /// Optional replacement `retired_wrapping_key_count`.
    pub retired_wrapping_key_count: Option<u32>,
    /// Optional replacement `active_blob_count`.
    pub active_blob_count: Option<usize>,
    /// Optional replacement `staged_upgrade_blob_count`.
    pub staged_upgrade_blob_count: Option<usize>,
    /// Optional replacement `entitlement_envelope_count`.
    pub entitlement_envelope_count: Option<usize>,
    /// Optional replacement `encrypted_issuance_secret_count`.
    pub encrypted_issuance_secret_count: Option<u32>,
    /// Optional replacement `erased_secret_buffer_count`.
    pub erased_secret_buffer_count: Option<u32>,
    /// Optional replacement `in_flight_key_count`.
    pub in_flight_key_count: Option<usize>,
    /// Optional replacement `settled_key_count`.
    pub settled_key_count: Option<usize>,
}

/// Builds valid [`CustodySubstituteSnapshot`].
#[must_use]
pub fn build_custody_substitute_snapshot(
    overrides: CustodySubstituteSnapshotOverrides,
) -> CustodySubstituteSnapshot {
    CustodySubstituteSnapshot {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_custody_member_declaration(CustodyMemberDeclarationOverrides::default())
        }),
        active_state: overrides
            .active_state
            .unwrap_or(CustodySubstituteState::Healthy),
        active_wrapping_key_generation: overrides
            .active_wrapping_key_generation
            .unwrap_or(MIN_CUSTODY_KEY_GENERATION),
        retired_wrapping_key_count: overrides.retired_wrapping_key_count.unwrap_or(0_u32),
        active_blob_count: overrides.active_blob_count.unwrap_or(0_usize),
        staged_upgrade_blob_count: overrides.staged_upgrade_blob_count.unwrap_or(0_usize),
        entitlement_envelope_count: overrides.entitlement_envelope_count.unwrap_or(0_usize),
        encrypted_issuance_secret_count: overrides.encrypted_issuance_secret_count.unwrap_or(0_u32),
        erased_secret_buffer_count: overrides.erased_secret_buffer_count.unwrap_or(0_u32),
        in_flight_key_count: overrides.in_flight_key_count.unwrap_or(0_usize),
        settled_key_count: overrides.settled_key_count.unwrap_or(0_usize),
    }
}
