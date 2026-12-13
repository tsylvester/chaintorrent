//! Test-support owned-object `Overrides`, `build_*` builders, and function mock for [`ReleaseCompatibilitySetProduct`], [`RelatedReleaseAndHashCardPair`], and [`super::run_compatibility_suite_conformance`].

#![allow(clippy::expect_used)]

use crate::credential_forms::IdentityScope;
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use super::interface_error::{
    CompatibilitySuiteConformanceCheck, CompatibilitySuiteConformanceDeps,
    CompatibilitySuiteConformanceParams, CompatibilitySuiteConformancePayload,
    CompatibilitySuiteConformanceReturn, CompatibilitySuiteConformanceSuccessReturn,
    CompatibilitySuiteProductSample, CompatibilitySuiteRegressionCase,
    RelatedReleaseAndHashCardPair,
};
use super::interface_hash_card::{DeploymentHashCardProduct, DeploymentHashCardReceiptParams};
use super::interface_products::{
    AdmitCompatibilityStatementParams, AdmitDeploymentHashCardParams,
    CompatibilityStatementConstructorParams, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParams, ReleaseCompatibilitySetConstructorParams,
    ReleaseCompatibilitySetProduct, ReleaseCompatibilitySetReceiptParams,
    ReleaseCompatibilitySetView,
};
use super::mock::{
    CompatibilityStatementConstructorParamsOverrides, DEFAULT_CLASSICAL_SUITE_FILL_BYTE,
    DEFAULT_PURE_PQ_SUITE_FILL_BYTE, DEFAULT_RELEASE_DIGEST_FILL_BYTE,
    build_compatibility_statement_product, default_statement_view_for_form_and_chain,
    suite_id_raw_bytes,
};
use super::mock_hash_card::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardViewOverrides,
    build_deployment_hash_card_product, build_deployment_hash_card_view,
};

/// Optional field overrides for [`build_release_compatibility_set_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReleaseCompatibilitySetViewOverrides {
    /// Optional replacement [`ReleaseCompatibilitySetFormDescriptor`].
    pub release_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement `64`-byte `release_set_digest`.
    pub release_set_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement admitted statements list.
    pub admitted_statements: Option<Vec<CompatibilityStatementProduct>>,
}

pub(super) fn default_admitted_statements_for_release_form(
    release_form: ReleaseCompatibilitySetFormDescriptor,
) -> Vec<CompatibilityStatementProduct> {
    match release_form {
        ReleaseCompatibilitySetFormDescriptor::DualStageRelease => vec![
            CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                form_descriptor: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                view: default_statement_view_for_form_and_chain(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    Some(SuiteChainFormsIdentifier::Evm),
                    Some(DEFAULT_CLASSICAL_SUITE_FILL_BYTE),
                ),
            })
            .expect("classical Evm statement builds"),
            CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                view: default_statement_view_for_form_and_chain(
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    Some(SuiteChainFormsIdentifier::ChainPq),
                    Some(DEFAULT_PURE_PQ_SUITE_FILL_BYTE),
                ),
            })
            .expect("pure PQ ChainPq statement builds"),
        ],
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnlyRelease => vec![
            CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                view: default_statement_view_for_form_and_chain(
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    Some(SuiteChainFormsIdentifier::ChainPq),
                    Some(DEFAULT_PURE_PQ_SUITE_FILL_BYTE),
                ),
            })
            .expect("pure PQ ChainPq statement builds"),
        ],
    }
}

/// Builds a valid [`ReleaseCompatibilitySetView`].
pub fn build_release_compatibility_set_view(
    overrides: ReleaseCompatibilitySetViewOverrides,
) -> ReleaseCompatibilitySetView {
    let release_form = overrides
        .release_form
        .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStageRelease);
    ReleaseCompatibilitySetView {
        release_form,
        release_set_digest: overrides
            .release_set_digest
            .unwrap_or([DEFAULT_RELEASE_DIGEST_FILL_BYTE; BYTES64_IDENTIFIER_BYTES]),
        admitted_statements: overrides
            .admitted_statements
            .unwrap_or_else(|| default_admitted_statements_for_release_form(release_form)),
    }
}

/// Optional field overrides for [`build_release_compatibility_set_constructor_params`] and [`build_release_compatibility_set_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReleaseCompatibilitySetConstructorParamsOverrides {
    /// Optional replacement [`ReleaseCompatibilitySetFormDescriptor`].
    pub form_descriptor: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement [`ReleaseCompatibilitySetView`].
    pub view: Option<ReleaseCompatibilitySetView>,
}

/// Builds valid [`ReleaseCompatibilitySetConstructorParams`].
pub fn build_release_compatibility_set_constructor_params(
    overrides: ReleaseCompatibilitySetConstructorParamsOverrides,
) -> ReleaseCompatibilitySetConstructorParams {
    match (overrides.form_descriptor, overrides.view) {
        (Some(form_descriptor), Some(view)) => ReleaseCompatibilitySetConstructorParams {
            form_descriptor,
            view,
        },
        (Some(form_descriptor), None) => ReleaseCompatibilitySetConstructorParams {
            form_descriptor,
            view: build_release_compatibility_set_view(ReleaseCompatibilitySetViewOverrides {
                release_form: Some(form_descriptor),
                ..ReleaseCompatibilitySetViewOverrides::default()
            }),
        },
        (None, Some(view)) => ReleaseCompatibilitySetConstructorParams {
            form_descriptor: view.release_form,
            view,
        },
        (None, None) => {
            let form_descriptor = ReleaseCompatibilitySetFormDescriptor::DualStageRelease;
            ReleaseCompatibilitySetConstructorParams {
                form_descriptor,
                view: build_release_compatibility_set_view(
                    ReleaseCompatibilitySetViewOverrides::default(),
                ),
            }
        }
    }
}

/// Builds a real [`ReleaseCompatibilitySetProduct`] via [`ReleaseCompatibilitySetProduct::try_new`].
pub fn build_release_compatibility_set_product(
    overrides: ReleaseCompatibilitySetConstructorParamsOverrides,
) -> ReleaseCompatibilitySetProduct {
    ReleaseCompatibilitySetProduct::try_new(build_release_compatibility_set_constructor_params(
        overrides,
    ))
    .expect("built ReleaseCompatibilitySetConstructorParams satisfy try_new invariants")
}

/// Optional field overrides for [`build_release_compatibility_set_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReleaseCompatibilitySetReceiptParamsOverrides {
    /// Optional replacement accepted [`ReleaseCompatibilitySetFormDescriptor`].
    pub accepted_form: Option<ReleaseCompatibilitySetFormDescriptor>,
}

/// Builds [`ReleaseCompatibilitySetReceiptParams`].
pub fn build_release_compatibility_set_receipt_params(
    overrides: ReleaseCompatibilitySetReceiptParamsOverrides,
) -> ReleaseCompatibilitySetReceiptParams {
    ReleaseCompatibilitySetReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStageRelease),
    }
}

/// Optional field overrides for [`build_admit_compatibility_statement_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitCompatibilityStatementParamsOverrides;

/// Builds [`AdmitCompatibilityStatementParams`] taking borrowed `statement` ahead of `overrides`.
pub fn build_admit_compatibility_statement_params<'a>(
    statement: &'a CompatibilityStatementProduct,
    _overrides: AdmitCompatibilityStatementParamsOverrides,
) -> AdmitCompatibilityStatementParams<'a> {
    AdmitCompatibilityStatementParams { statement }
}

/// Optional field overrides for [`build_admit_deployment_hash_card_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitDeploymentHashCardParamsOverrides {
    /// Optional replacement accepted [`DeploymentHashCardFormDescriptor`].
    pub accepted_hash_card_form: Option<DeploymentHashCardFormDescriptor>,
}

/// Builds [`AdmitDeploymentHashCardParams`] taking borrowed `hash_card` ahead of `overrides`.
pub fn build_admit_deployment_hash_card_params<'a>(
    hash_card: &'a DeploymentHashCardProduct,
    overrides: AdmitDeploymentHashCardParamsOverrides,
) -> AdmitDeploymentHashCardParams<'a> {
    AdmitDeploymentHashCardParams {
        accepted_hash_card_form: overrides
            .accepted_hash_card_form
            .unwrap_or_else(|| hash_card.form_descriptor()),
        hash_card,
    }
}

/// Optional field overrides for [`build_related_release_and_hash_card_pair`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelatedReleaseAndHashCardPairOverrides {
    /// Optional replacement [`ReleaseCompatibilitySetProduct`].
    pub release_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional replacement [`DeploymentHashCardProduct`].
    pub hash_card: Option<DeploymentHashCardProduct>,
}

pub(super) fn build_admitting_release_set_for_statement(
    release_form: ReleaseCompatibilitySetFormDescriptor,
    statement: &CompatibilityStatementProduct,
    release_digest_fill: u8,
) -> ReleaseCompatibilitySetProduct {
    let stmt_view = statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: statement.form_descriptor(),
        })
        .expect("statement decodes cleanly");
    let target_bytes = suite_id_raw_bytes(stmt_view.suite_id());
    let mut entries = vec![statement.clone()];

    if release_form.requires_classical_and_pq_stage_coverage() {
        let has_classical_evm = statement.form_descriptor()
            == CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
            && stmt_view.chain_forms() == SuiteChainFormsIdentifier::Evm;
        let has_pq_chain = statement.form_descriptor().uses_lattice_algebra()
            && stmt_view.chain_forms() == SuiteChainFormsIdentifier::ChainPq;
        if !has_classical_evm {
            let fill = if target_bytes == [DEFAULT_CLASSICAL_SUITE_FILL_BYTE; 64] {
                0x14_u8
            } else {
                DEFAULT_CLASSICAL_SUITE_FILL_BYTE
            };
            entries.push(
                CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                    form_descriptor: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    view: default_statement_view_for_form_and_chain(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                        Some(SuiteChainFormsIdentifier::Evm),
                        Some(fill),
                    ),
                })
                .expect("companion classical Evm statement builds"),
            );
        }
        if !has_pq_chain {
            let fill = if target_bytes == [DEFAULT_PURE_PQ_SUITE_FILL_BYTE; 64] {
                0x32_u8
            } else {
                DEFAULT_PURE_PQ_SUITE_FILL_BYTE
            };
            entries.push(
                CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                    form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    view: default_statement_view_for_form_and_chain(
                        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                        Some(SuiteChainFormsIdentifier::ChainPq),
                        Some(fill),
                    ),
                })
                .expect("companion PQ ChainPq statement builds"),
            );
        }
    }

    entries.sort_by_key(|entry| {
        let decoded = entry
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: entry.form_descriptor(),
            })
            .expect("entry decodes");
        suite_id_raw_bytes(decoded.suite_id())
    });
    entries.dedup();

    build_release_compatibility_set_product(ReleaseCompatibilitySetConstructorParamsOverrides {
        form_descriptor: Some(release_form),
        view: Some(build_release_compatibility_set_view(
            ReleaseCompatibilitySetViewOverrides {
                release_form: Some(release_form),
                release_set_digest: Some([release_digest_fill.max(1); BYTES64_IDENTIFIER_BYTES]),
                admitted_statements: Some(entries),
            },
        )),
    })
}

/// Builds a valid admitted [`RelatedReleaseAndHashCardPair`].
pub fn build_related_release_and_hash_card_pair(
    overrides: RelatedReleaseAndHashCardPairOverrides,
) -> RelatedReleaseAndHashCardPair {
    match (overrides.release_set, overrides.hash_card) {
        (Some(release_set), Some(hash_card)) => RelatedReleaseAndHashCardPair {
            release_set,
            hash_card,
        },
        (None, Some(hash_card)) => {
            let hc_view = hash_card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hash_card.form_descriptor(),
                    admitted_release_set: None,
                })
                .expect("supplied hash_card decodes cleanly");
            let release_form = if hc_view
                .compatibility_statement
                .form_descriptor()
                .uses_lattice_algebra()
            {
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnlyRelease
            } else {
                ReleaseCompatibilitySetFormDescriptor::DualStageRelease
            };
            let release_set = build_admitting_release_set_for_statement(
                release_form,
                &hc_view.compatibility_statement,
                0xD1,
            );
            RelatedReleaseAndHashCardPair {
                release_set,
                hash_card,
            }
        }
        (Some(release_set), None) => {
            let rel_view = release_set
                .decode_receipt(ReleaseCompatibilitySetReceiptParams {
                    accepted_form: release_set.form_descriptor(),
                })
                .expect("supplied release_set decodes cleanly");
            let first_stmt = rel_view
                .admitted_statements
                .first()
                .expect("valid release_set is non-empty")
                .clone();
            let stmt_view = first_stmt
                .decode_receipt(CompatibilityStatementReceiptParams {
                    accepted_form: first_stmt.form_descriptor(),
                })
                .expect("admitted statement decodes cleanly");
            let hc_form = if stmt_view.identity_scope() == IdentityScope::AssetScope {
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
            } else {
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
            };
            let hash_card =
                build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                    form_descriptor: Some(hc_form),
                    view: Some(build_deployment_hash_card_view(
                        DeploymentHashCardViewOverrides {
                            hash_card_form: Some(hc_form),
                            compatibility_statement: Some(first_stmt),
                            ..DeploymentHashCardViewOverrides::default()
                        },
                    )),
                });
            RelatedReleaseAndHashCardPair {
                release_set,
                hash_card,
            }
        }
        (None, None) => {
            let hash_card = build_deployment_hash_card_product(
                DeploymentHashCardConstructorParamsOverrides::default(),
            );
            let hc_view = hash_card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hash_card.form_descriptor(),
                    admitted_release_set: None,
                })
                .expect("default hash_card decodes cleanly");
            let release_set = build_admitting_release_set_for_statement(
                ReleaseCompatibilitySetFormDescriptor::DualStageRelease,
                &hc_view.compatibility_statement,
                0xD1,
            );
            RelatedReleaseAndHashCardPair {
                release_set,
                hash_card,
            }
        }
    }
}

/// Optional field overrides for [`build_compatibility_suite_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteConformanceDepsOverrides;

/// Builds [`CompatibilitySuiteConformanceDeps`].
pub fn build_compatibility_suite_conformance_deps(
    _overrides: CompatibilitySuiteConformanceDepsOverrides,
) -> CompatibilitySuiteConformanceDeps {
    CompatibilitySuiteConformanceDeps
}

/// Optional field overrides for [`build_compatibility_suite_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`CompatibilitySuiteConformanceParams`].
pub fn build_compatibility_suite_conformance_params(
    overrides: CompatibilitySuiteConformanceParamsOverrides,
) -> CompatibilitySuiteConformanceParams {
    CompatibilitySuiteConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(4),
        seed: overrides.seed.unwrap_or([0x4D_u8; 32]),
    }
}

/// Optional field overrides for [`build_compatibility_suite_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteRegressionCaseOverrides {
    /// Optional replacement [`CompatibilitySuiteConformanceCheck`].
    pub check: Option<CompatibilitySuiteConformanceCheck>,
    /// Optional replacement [`CompatibilitySuiteProductSample`].
    pub sample: Option<CompatibilitySuiteProductSample>,
}

/// Builds [`CompatibilitySuiteRegressionCase`].
pub fn build_compatibility_suite_regression_case(
    overrides: CompatibilitySuiteRegressionCaseOverrides,
) -> CompatibilitySuiteRegressionCase {
    let check = overrides
        .check
        .unwrap_or(CompatibilitySuiteConformanceCheck::CompatibilityStatementValidRoundTrip);
    let sample = overrides.sample.unwrap_or_else(|| {
        CompatibilitySuiteProductSample::CompatibilityStatement(
            build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides::default(),
            ),
        )
    });
    CompatibilitySuiteRegressionCase { check, sample }
}

/// Optional field overrides for [`build_compatibility_suite_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<CompatibilitySuiteRegressionCase>>,
}

/// Builds [`CompatibilitySuiteConformancePayload`].
pub fn build_compatibility_suite_conformance_payload(
    overrides: CompatibilitySuiteConformancePayloadOverrides,
) -> CompatibilitySuiteConformancePayload {
    CompatibilitySuiteConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_compatibility_suite_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`CompatibilitySuiteConformanceSuccessReturn`].
pub fn build_compatibility_suite_conformance_success_return(
    overrides: CompatibilitySuiteConformanceSuccessReturnOverrides,
) -> CompatibilitySuiteConformanceSuccessReturn {
    CompatibilitySuiteConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Function mock matching [`super::CompatibilitySuiteConformanceFn`].
pub fn mock_run_compatibility_suite_conformance(
    _deps: &CompatibilitySuiteConformanceDeps,
    _params: CompatibilitySuiteConformanceParams,
    _payload: CompatibilitySuiteConformancePayload,
) -> CompatibilitySuiteConformanceReturn {
    Ok(build_compatibility_suite_conformance_success_return(
        CompatibilitySuiteConformanceSuccessReturnOverrides::default(),
    ))
}
