//! Reusable `test-support` builders, persisted regression fixtures, and standalone function mock for [`super::run_wallet_declaration_conformance`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::interface::{
    WalletIdentifier, WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
};
use super::interface_error::{
    WalletDeclarationConformanceCheck, WalletDeclarationConformanceDeps,
    WalletDeclarationConformanceError, WalletDeclarationConformanceParams,
    WalletDeclarationConformancePayload, WalletDeclarationConformanceReturn,
    WalletDeclarationConformanceSuccessReturn, WalletDeclarationRegressionCase,
    WalletDeclarationSample,
};
use super::mock_products::{
    WalletSessionBindingConstructorParamsOverrides, WalletSigningRequestConstructorParamsOverrides,
    build_wallet_session_binding, build_wallet_signing_request,
};

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x57_u8; 32];
const DEFAULT_CONFORMANCE_PROPTEST_CASES: u32 = 8;

/// Optional field overrides for [`build_wallet_declaration_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletDeclarationRegressionCaseOverrides {
    /// Optional replacement regression label.
    pub label: Option<String>,
    /// Optional replacement conformance check.
    pub check: Option<WalletDeclarationConformanceCheck>,
    /// Optional replacement reduced sample.
    pub sample: Option<WalletDeclarationSample>,
}

/// Builds a valid persisted [`WalletDeclarationRegressionCase`].
pub fn build_wallet_declaration_regression_case(
    overrides: WalletDeclarationRegressionCaseOverrides,
) -> WalletDeclarationRegressionCase {
    WalletDeclarationRegressionCase {
        label: overrides
            .label
            .unwrap_or_else(|| "malformed-zero-evm-caip10".to_owned()),
        check: overrides
            .check
            .unwrap_or(WalletDeclarationConformanceCheck::Caip10MalformedRejected),
        sample: overrides.sample.unwrap_or_else(|| {
            WalletDeclarationSample::Caip10Text(format!("eip155:8453:0x{}", "00".repeat(20)))
        }),
    }
}

/// Unit overrides struct for [`build_wallet_declaration_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletDeclarationConformanceDepsOverrides;

/// Builds [`WalletDeclarationConformanceDeps`].
pub fn build_wallet_declaration_conformance_deps(
    _overrides: WalletDeclarationConformanceDepsOverrides,
) -> WalletDeclarationConformanceDeps {
    WalletDeclarationConformanceDeps
}

/// Optional field overrides for [`build_wallet_declaration_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletDeclarationConformanceParamsOverrides {
    /// Optional replacement seeded `proptest` sample count per check.
    pub proptest_cases: Option<u32>,
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`WalletDeclarationConformanceParams`] with deterministic seed and bounded sample budget.
pub fn build_wallet_declaration_conformance_params(
    overrides: WalletDeclarationConformanceParamsOverrides,
) -> WalletDeclarationConformanceParams {
    WalletDeclarationConformanceParams {
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(DEFAULT_CONFORMANCE_PROPTEST_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Builds the default persisted regression fixtures covering all `9` [`WalletDeclarationConformanceCheck`] invariants.
fn default_regression_cases() -> Vec<WalletDeclarationRegressionCase> {
    let valid_base_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
            view: None,
        });
    let valid_pq_request =
        build_wallet_signing_request(WalletSigningRequestConstructorParamsOverrides {
            form_descriptor: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
            view: None,
        });
    vec![
        WalletDeclarationRegressionCase {
            label: "valid-base-caip10-round-trip".to_owned(),
            check: WalletDeclarationConformanceCheck::Caip10ValidRoundTrip,
            sample: WalletDeclarationSample::Caip10Text(format!(
                "eip155:8453:0x{}",
                "24".repeat(20)
            )),
        },
        build_wallet_declaration_regression_case(
            WalletDeclarationRegressionCaseOverrides::default(),
        ),
        WalletDeclarationRegressionCase {
            label: "valid-eip1193-session-round-trip".to_owned(),
            check: WalletDeclarationConformanceCheck::SessionBindingValidRoundTrip,
            sample: WalletDeclarationSample::SessionBindingFrame {
                form_descriptor: WalletSessionFormDescriptor::Eip1193BaseEip712,
                raw_bytes: valid_base_session.raw_encoding_for_test().to_vec(),
            },
        },
        WalletDeclarationRegressionCase {
            label: "malformed-session-zero-version".to_owned(),
            check: WalletDeclarationConformanceCheck::SessionBindingMalformedRejected,
            sample: WalletDeclarationSample::SessionBindingFrame {
                form_descriptor: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                raw_bytes: vec![0_u8; 143],
            },
        },
        WalletDeclarationRegressionCase {
            label: "valid-chainpq-request-round-trip".to_owned(),
            check: WalletDeclarationConformanceCheck::SigningRequestValidRoundTrip,
            sample: WalletDeclarationSample::SigningRequestFrame {
                form_descriptor: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
                raw_bytes: valid_pq_request.raw_encoding_for_test().to_vec(),
            },
        },
        WalletDeclarationRegressionCase {
            label: "valid-chainpq-assemble-signed-intent".to_owned(),
            check: WalletDeclarationConformanceCheck::SigningRequestSignedIntentPreservation,
            sample: WalletDeclarationSample::SigningRequestFrame {
                form_descriptor: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
                raw_bytes: valid_pq_request.raw_encoding_for_test().to_vec(),
            },
        },
        WalletDeclarationRegressionCase {
            label: "malformed-request-empty-frame".to_owned(),
            check: WalletDeclarationConformanceCheck::SigningRequestMalformedRejected,
            sample: WalletDeclarationSample::SigningRequestFrame {
                form_descriptor: WalletSigningRequestFormDescriptor::BaseEip712,
                raw_bytes: Vec::new(),
            },
        },
        WalletDeclarationRegressionCase {
            label: "iw07-custody-issuance-secret-refused".to_owned(),
            check: WalletDeclarationConformanceCheck::SigningOnlySecretIsolation,
            sample: WalletDeclarationSample::SecretForm(SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 32,
            }),
        },
        WalletDeclarationRegressionCase {
            label: "bs32-eip1193-chainpq-refused".to_owned(),
            check: WalletDeclarationConformanceCheck::Eip1193BaseOnlyNamespaceScoping,
            sample: WalletDeclarationSample::MemberNamespacePair {
                wallet_identifier: WalletIdentifier::Eip1193,
                namespace: Caip2ChainNamespace::ChainPq,
            },
        },
    ]
}

/// Optional field overrides for [`build_wallet_declaration_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletDeclarationConformancePayloadOverrides {
    /// Optional replacement persisted regression fixture list.
    pub regression_cases: Option<Vec<WalletDeclarationRegressionCase>>,
}

/// Builds [`WalletDeclarationConformancePayload`] populated with persisted regression fixtures covering all `9` invariants.
pub fn build_wallet_declaration_conformance_payload(
    overrides: WalletDeclarationConformancePayloadOverrides,
) -> WalletDeclarationConformancePayload {
    WalletDeclarationConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_regression_cases),
    }
}

/// Optional field overrides for [`build_wallet_declaration_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletDeclarationConformanceSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<u64>,
}

/// Builds [`WalletDeclarationConformanceSuccessReturn`].
pub fn build_wallet_declaration_conformance_success_return(
    overrides: WalletDeclarationConformanceSuccessReturnOverrides,
) -> WalletDeclarationConformanceSuccessReturn {
    WalletDeclarationConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(9),
    }
}

/// Optional field overrides for [`build_wallet_declaration_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletDeclarationConformanceErrorOverrides {
    /// Optional replacement failing conformance check.
    pub check: Option<WalletDeclarationConformanceCheck>,
    /// Optional replacement failing reduced sample.
    pub sample: Option<WalletDeclarationSample>,
    /// Optional replacement secret-free diagnostic detail.
    pub detail: Option<String>,
}

/// Builds [`WalletDeclarationConformanceError`].
pub fn build_wallet_declaration_conformance_error(
    overrides: WalletDeclarationConformanceErrorOverrides,
) -> WalletDeclarationConformanceError {
    WalletDeclarationConformanceError {
        check: overrides
            .check
            .unwrap_or(WalletDeclarationConformanceCheck::Caip10MalformedRejected),
        sample: overrides
            .sample
            .unwrap_or_else(|| WalletDeclarationSample::Caip10Text("eip155:0:0x00".to_owned())),
        detail: overrides
            .detail
            .unwrap_or_else(|| "malformed sample was unexpectedly admitted".to_owned()),
    }
}

/// Production-typed standalone function mock for [`super::run_wallet_declaration_conformance`].
pub fn mock_run_wallet_declaration_conformance(
    _deps: &WalletDeclarationConformanceDeps,
    _params: WalletDeclarationConformanceParams,
    _payload: WalletDeclarationConformancePayload,
) -> WalletDeclarationConformanceReturn {
    Ok(build_wallet_declaration_conformance_success_return(
        WalletDeclarationConformanceSuccessReturnOverrides::default(),
    ))
}
