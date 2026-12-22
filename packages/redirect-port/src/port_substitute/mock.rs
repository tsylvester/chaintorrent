//! Reusable `test-support` constructor/real-substitute builders and control/contract re-exports for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreDeclaration, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicyConstructorParamsOverrides,
    build_idempotency_namespace, build_idempotency_store_declaration,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES, build_idempotency_store_port_substitute,
    build_idempotency_store_substitute_subject_factory,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};

use crate::declaration::{
    RedirectMemberDeclaration, RedirectPresentRootForm, RedirectPriorConfigBaseline,
    build_redirect_member_declaration,
};

use super::interface::{
    RedirectPortSubstitute, RedirectPortSubstituteConstructorParams,
    RedirectPortSubstituteSubjectFactory, RedirectPortSubstituteSubjectFactoryConstructorParams,
    RedirectSubstituteFromFactoryParams, RedirectSubstituteState,
    SUBSTITUTE_REDIRECT_DIGEST_KEY_BYTES,
};

pub use super::mock_contract::{
    AdvanceRedirectContractClockParamsOverrides, AdvanceRedirectContractClockPayloadOverrides,
    InjectRedirectHostDriftParamsOverrides, InjectRedirectHostDriftPayloadOverrides,
    PrepareRedirectPortContractSubjectParamsOverrides,
    PrepareRedirectPortContractSubjectPayloadOverrides,
    PreparedRedirectPortContractSubjectOverrides, RedirectInitialHostConfigOverrides,
    RedirectPortContractRegressionCaseOverrides, RedirectPortContractReportOverrides,
    RedirectPortContractRunnerDepsOverrides, RedirectPortContractRunnerParamsOverrides,
    RedirectPortContractRunnerPayloadOverrides, build_advance_redirect_contract_clock_params,
    build_advance_redirect_contract_clock_payload, build_inject_redirect_host_drift_params,
    build_inject_redirect_host_drift_payload, build_prepare_redirect_port_contract_subject_params,
    build_prepare_redirect_port_contract_subject_payload,
    build_prepared_redirect_port_contract_subject, build_redirect_initial_host_config,
    build_redirect_port_contract_regression_case, build_redirect_port_contract_report,
    build_redirect_port_contract_runner_deps, build_redirect_port_contract_runner_params,
    build_redirect_port_contract_runner_payload, mock_run_redirect_port_contract,
};
pub use super::mock_control::{
    AdvanceRedirectSubstituteClockParamsOverrides, AdvanceRedirectSubstituteClockPayloadOverrides,
    InspectRedirectSubstituteSnapshotParamsOverrides,
    InspectRedirectSubstituteSnapshotPayloadOverrides, RedirectSubstituteClockAdvancedOverrides,
    RedirectSubstituteDriftInjectedOverrides, RedirectSubstituteHostConfigSummaryOverrides,
    RedirectSubstituteSnapshotOverrides, RedirectSubstituteStateTransitionedOverrides,
    SeedRedirectHostConfigParamsOverrides, SeedRedirectHostConfigPayloadOverrides,
    SimulateRedirectConfigDriftParamsOverrides, SimulateRedirectConfigDriftPayloadOverrides,
    TransitionRedirectSubstituteStateParamsOverrides,
    TransitionRedirectSubstituteStatePayloadOverrides,
    build_advance_redirect_substitute_clock_params,
    build_advance_redirect_substitute_clock_payload,
    build_inspect_redirect_substitute_snapshot_params,
    build_inspect_redirect_substitute_snapshot_payload, build_redirect_substitute_clock_advanced,
    build_redirect_substitute_drift_injected, build_redirect_substitute_host_config_summary,
    build_redirect_substitute_snapshot, build_redirect_substitute_state_transitioned,
    build_seed_redirect_host_config_params, build_seed_redirect_host_config_payload,
    build_simulate_redirect_config_drift_params, build_simulate_redirect_config_drift_payload,
    build_transition_redirect_substitute_state_params,
    build_transition_redirect_substitute_state_payload,
};

pub(super) const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_DIGEST_KEY_FILL_BYTE: u8 = 0x4D_u8;
const DEFAULT_WRAPPING_KEY_FILL_BYTE: u8 = 0x5A_u8;
pub(super) const DEFAULT_PRESENT_ROOT_FORM: RedirectPresentRootForm =
    RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };

pub(super) fn build_default_digest_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: SUBSTITUTE_REDIRECT_DIGEST_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_DIGEST_KEY_FILL_BYTE;
            SUBSTITUTE_REDIRECT_DIGEST_KEY_BYTES
        ]),
    })
}

pub(super) fn build_default_store_wrapping_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_WRAPPING_KEY_FILL_BYTE;
            SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES
        ]),
    })
}

pub(super) fn build_default_store_plan_params() -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some("stage.redirect.npm".to_owned()),
        }),
        timing_policy: build_retention_and_lease_policy(
            RetentionAndLeasePolicyConstructorParamsOverrides {
                lease_duration_millis: Some(5_000),
                retention_duration_millis: Some(60_000),
            },
        ),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    })
}

pub(super) fn build_default_store_deps_and_substitute(
    initial_unix_millis: u64,
    store_declaration: IdempotencyStoreDeclaration,
) -> (IdempotencyStoreCallDeps, IdempotencyStorePortSubstitute) {
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_declaration.clone()),
            initial_unix_millis: Some(initial_unix_millis),
            ..Default::default()
        },
    );
    let deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            store_declaration.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: store_declaration,
                port: Arc::new(store_sub.clone()),
            },
        )]),
    };
    (deps, store_sub)
}

pub(super) fn build_default_prior_absent_baseline() -> RedirectPriorConfigBaseline {
    RedirectPriorConfigBaseline::PriorAbsent {
        absent_root: build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(DEFAULT_PRESENT_ROOT_FORM.absent_merkle_root_form()),
            ..Default::default()
        }),
    }
}

/// Optional field overrides for [`build_redirect_port_substitute_constructor_params`] and [`build_redirect_port_substitute`].
#[derive(Clone, Default)]
pub struct RedirectPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`RedirectMemberDeclaration`].
    pub declaration: Option<RedirectMemberDeclaration>,
    /// Optional replacement initial [`RedirectSubstituteState`].
    pub initial_state: Option<RedirectSubstituteState>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `DerivedKeyMaterial` [`SecretWrapper`].
    pub digest_key: Option<SecretWrapper>,
    /// Optional replacement durable idempotency-store collaborator map.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement store member identifier.
    pub store_member: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement holder-scoped store plan parameters.
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional explicit attached [`IdempotencyStorePortSubstitute`] (`Some(None)` clears explicitly).
    pub backing_store_substitute: Option<Option<IdempotencyStorePortSubstitute>>,
}

impl Debug for RedirectPortSubstituteConstructorParamsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectPortSubstituteConstructorParamsOverrides")
            .field("has_declaration", &self.declaration.is_some())
            .field("initial_state", &self.initial_state)
            .field("initial_unix_millis", &self.initial_unix_millis)
            .field(
                "digest_key_form",
                &self.digest_key.as_ref().map(SecretWrapper::form_descriptor),
            )
            .field("has_idempotency_store", &self.idempotency_store.is_some())
            .field("store_member", &self.store_member)
            .field("has_store_plan_params", &self.store_plan_params.is_some())
            .field(
                "has_backing_store_substitute",
                &self.backing_store_substitute.as_ref().map(Option::is_some),
            )
            .finish()
    }
}

/// Builds valid [`RedirectPortSubstituteConstructorParams`].
#[must_use]
pub fn build_redirect_port_substitute_constructor_params(
    overrides: RedirectPortSubstituteConstructorParamsOverrides,
) -> RedirectPortSubstituteConstructorParams {
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS);
    let store_decl = build_idempotency_store_declaration(Default::default());
    let default_store_member = store_decl.identifier();
    let (default_deps, default_store_sub) =
        build_default_store_deps_and_substitute(initial_unix_millis.max(1), store_decl);
    RedirectPortSubstituteConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_redirect_member_declaration(Default::default())),
        initial_state: overrides
            .initial_state
            .unwrap_or(RedirectSubstituteState::Healthy),
        initial_unix_millis,
        digest_key: overrides
            .digest_key
            .unwrap_or_else(build_default_digest_key),
        idempotency_store: overrides.idempotency_store.unwrap_or(default_deps),
        store_member: overrides.store_member.unwrap_or(default_store_member),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(build_default_store_plan_params),
        backing_store_substitute: overrides
            .backing_store_substitute
            .unwrap_or(Some(default_store_sub)),
    }
}

/// Builds a real stateful [`RedirectPortSubstitute`] from valid overrides without panicking.
#[must_use]
pub fn build_redirect_port_substitute(
    overrides: RedirectPortSubstituteConstructorParamsOverrides,
) -> RedirectPortSubstitute {
    let params = build_redirect_port_substitute_constructor_params(overrides);
    match RedirectPortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => {
            let factory = build_redirect_port_substitute_subject_factory(Default::default());
            RedirectPortSubstitute::from_subject_factory(RedirectSubstituteFromFactoryParams {
                initial_unix_millis: factory.default_initial_nonzero_unix_millis(),
                factory,
                initial_state: RedirectSubstituteState::Healthy,
            })
        }
    }
}

/// Optional field overrides for [`build_redirect_substitute_from_factory_params`].
#[derive(Clone, Default)]
pub struct RedirectSubstituteFromFactoryParamsOverrides {
    /// Optional replacement [`RedirectPortSubstituteSubjectFactory`].
    pub factory: Option<RedirectPortSubstituteSubjectFactory>,
    /// Optional replacement initial [`RedirectSubstituteState`].
    pub initial_state: Option<RedirectSubstituteState>,
    /// Optional replacement validated nonzero `initial_unix_millis`.
    pub initial_unix_millis: Option<NonZeroU64>,
}

impl Debug for RedirectSubstituteFromFactoryParamsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectSubstituteFromFactoryParamsOverrides")
            .field("has_factory", &self.factory.is_some())
            .field("initial_state", &self.initial_state)
            .field("initial_unix_millis", &self.initial_unix_millis)
            .finish()
    }
}

/// Builds valid [`RedirectSubstituteFromFactoryParams`].
#[must_use]
pub fn build_redirect_substitute_from_factory_params(
    overrides: RedirectSubstituteFromFactoryParamsOverrides,
) -> RedirectSubstituteFromFactoryParams {
    let factory = overrides
        .factory
        .unwrap_or_else(|| build_redirect_port_substitute_subject_factory(Default::default()));
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or_else(|| factory.default_initial_nonzero_unix_millis());
    RedirectSubstituteFromFactoryParams {
        factory,
        initial_state: overrides
            .initial_state
            .unwrap_or(RedirectSubstituteState::Healthy),
        initial_unix_millis,
    }
}

/// Optional field overrides for [`build_redirect_port_substitute_subject_factory_constructor_params`] and [`build_redirect_port_substitute_subject_factory`].
#[derive(Clone, Default)]
pub struct RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement [`RedirectMemberDeclaration`].
    pub declaration: Option<RedirectMemberDeclaration>,
    /// Optional replacement `default_initial_unix_millis`.
    pub default_initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `DerivedKeyMaterial` [`SecretWrapper`].
    pub digest_key: Option<SecretWrapper>,
    /// Optional replacement [`IdempotencyStoreDeclaration`].
    pub store_declaration: Option<IdempotencyStoreDeclaration>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub store_wrapping_key: Option<SecretWrapper>,
}

impl Debug for RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides")
            .field("has_declaration", &self.declaration.is_some())
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .field(
                "digest_key_form",
                &self.digest_key.as_ref().map(SecretWrapper::form_descriptor),
            )
            .field("has_store_declaration", &self.store_declaration.is_some())
            .field("has_store_plan_params", &self.store_plan_params.is_some())
            .field(
                "store_wrapping_key_form",
                &self
                    .store_wrapping_key
                    .as_ref()
                    .map(SecretWrapper::form_descriptor),
            )
            .finish()
    }
}

/// Builds valid [`RedirectPortSubstituteSubjectFactoryConstructorParams`].
#[must_use]
pub fn build_redirect_port_substitute_subject_factory_constructor_params(
    overrides: RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides,
) -> RedirectPortSubstituteSubjectFactoryConstructorParams {
    RedirectPortSubstituteSubjectFactoryConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_redirect_member_declaration(Default::default())),
        default_initial_unix_millis: overrides
            .default_initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        digest_key: overrides
            .digest_key
            .unwrap_or_else(build_default_digest_key),
        store_declaration: overrides
            .store_declaration
            .unwrap_or_else(|| build_idempotency_store_declaration(Default::default())),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(build_default_store_plan_params),
        store_wrapping_key: overrides
            .store_wrapping_key
            .unwrap_or_else(build_default_store_wrapping_key),
    }
}

/// Builds a real validated [`RedirectPortSubstituteSubjectFactory`] from valid overrides without panicking.
#[must_use]
pub fn build_redirect_port_substitute_subject_factory(
    overrides: RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides,
) -> RedirectPortSubstituteSubjectFactory {
    let params = build_redirect_port_substitute_subject_factory_constructor_params(overrides);
    match RedirectPortSubstituteSubjectFactory::try_new(params) {
        Ok(factory) => factory,
        Err(_) => RedirectPortSubstituteSubjectFactory {
            declaration: build_redirect_member_declaration(Default::default()),
            default_initial_unix_millis: NonZeroU64::MIN,
            digest_key: build_default_digest_key(),
            store_plan_params: build_default_store_plan_params(),
            store_factory: build_idempotency_store_substitute_subject_factory(
                IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides::default(),
            ),
        },
    }
}
