//! Unit tests for `FirstFinderStageCallDeps` construction/accessors, secret-free `Debug` diagnostics, and shared async/port test helpers in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::MIN_C12_MP_TRAPDOOR_T0_BYTES;

use crate::declaration::FirstFinderStageIdentifier;
use crate::port::{
    DeploymentBootstrapInputOverrides, FirstFinderDurableBootstrapInputOverrides,
    FirstFinderStageCallFuture, FirstFinderStageFreshInput, FirstFinderStageInvocationEnvelope,
    FirstFinderStageOutput, FirstFinderStagePortParams, FirstFinderStagePortPayload,
    FirstFinderStagePortPayloadOverrides, FirstFinderStagePortReturn,
    ForegroundCasServedOutputOverrides, IFirstFinderStagePort, build_deployment_bootstrap_input,
    build_first_finder_durable_bootstrap_input, build_first_finder_stage_port_payload,
    build_foreground_cas_served_output,
};

use super::interface::{
    FirstFinderStageCallDeps, FirstFinderStageCallDepsParams, FirstFinderStageCallPayload,
};
use super::mock::{
    FirstFinderStageCallDepsOverrides, FirstFinderStageConsumerContractPayloadOverrides,
    FirstFinderStageContractDepsOverrides, FirstFinderStageMalformedInputCaseOverrides,
    FirstFinderStageProducerContractCaseOverrides,
    FirstFinderStageProducerContractPayloadOverrides, FirstFinderStageUnacceptedFormCaseOverrides,
    FirstFinderStageUnacceptedInvocationOverrides, build_first_finder_stage_call_deps,
    build_first_finder_stage_consumer_contract_payload, build_first_finder_stage_contract_deps,
    build_first_finder_stage_malformed_input_case, build_first_finder_stage_producer_contract_case,
    build_first_finder_stage_producer_contract_payload,
    build_first_finder_stage_unaccepted_form_case, build_first_finder_stage_unaccepted_invocation,
};

pub(super) fn poll_ready_once<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("test future unexpectedly returned Poll::Pending"),
    }
}

pub(super) fn assert_send<T: Send>(_: &T) {}

pub(super) fn assert_send_sync<T: Send + Sync>() {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SyntheticMemberError {
    pub(super) code: u32,
}

impl Display for SyntheticMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "synthetic_member_error({})", self.code)
    }
}

impl Error for SyntheticMemberError {}

type PortHandler = Box<
    dyn FnMut(FirstFinderStagePortParams, FirstFinderStagePortPayload) -> FirstFinderStagePortReturn
        + Send,
>;

pub(super) struct ScriptedStagePort {
    handler: Mutex<PortHandler>,
}

impl ScriptedStagePort {
    pub(super) fn from_handler<F>(handler: F) -> Arc<dyn IFirstFinderStagePort>
    where
        F: FnMut(
                FirstFinderStagePortParams,
                FirstFinderStagePortPayload,
            ) -> FirstFinderStagePortReturn
            + Send
            + 'static,
    {
        Arc::new(Self {
            handler: Mutex::new(Box::new(handler)),
        })
    }

    pub(super) fn returning_foreground_served() -> Arc<dyn IFirstFinderStagePort> {
        Self::from_handler(|_params, _payload| {
            Ok(FirstFinderStageOutput::ForegroundCasServed(Box::new(
                build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default()),
            )))
        })
    }
}

impl IFirstFinderStagePort for ScriptedStagePort {
    fn invoke<'a>(
        &'a self,
        params: FirstFinderStagePortParams,
        payload: FirstFinderStagePortPayload,
    ) -> FirstFinderStageCallFuture<'a> {
        let outcome = match self.handler.lock() {
            Ok(mut guard) => (guard)(params, payload),
            Err(_) => panic!("scripted stage port mutex poisoned"),
        };
        Box::pin(async move { outcome })
    }
}

pub(super) fn build_deps_with_bootstrap(
    port: Arc<dyn IFirstFinderStagePort>,
) -> FirstFinderStageCallDeps {
    FirstFinderStageCallDeps::from_members(FirstFinderStageCallDepsParams {
        members: BTreeMap::from([(FirstFinderStageIdentifier::Bootstrap, port)]),
    })
}

pub(super) fn build_durable_payload_with_canary_secrets(
    canary_byte: u8,
) -> FirstFinderStageCallPayload {
    let entropy_draw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![canary_byte; 32]),
    });
    let cipher_state = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::CipherState {
            declared_byte_length: 48,
        }),
        secret_bytes: Some(vec![canary_byte; 48]),
    });
    let trapdoor_intermediate = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::TrapdoorSetupIntermediate {
            declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
        }),
        secret_bytes: Some(vec![canary_byte; MIN_C12_MP_TRAPDOOR_T0_BYTES]),
    });
    let deployment_bootstrap =
        build_deployment_bootstrap_input(DeploymentBootstrapInputOverrides {
            entropy_draw: Some(entropy_draw),
            cipher_state: Some(cipher_state),
            trapdoor_intermediate: Some(Some(trapdoor_intermediate)),
            ..DeploymentBootstrapInputOverrides::default()
        });
    let durable =
        build_first_finder_durable_bootstrap_input(FirstFinderDurableBootstrapInputOverrides {
            deployment_bootstrap: Some(deployment_bootstrap),
            ..FirstFinderDurableBootstrapInputOverrides::default()
        });
    build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides {
        envelope: Some(FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::DurableBootstrap(Box::new(durable)),
        )),
        ..FirstFinderStagePortPayloadOverrides::default()
    })
}

/// Covers: FF-01@v3, FF-02@v3, FF-03@v3, BRANCH-CALL-DEPS-FROM-MEMBERS-AND-ACCESSORS
/// Contract: FirstFinderStageCallDeps::from_members admits empty and populated member maps behind FirstFinderStageIdentifier keys without exposing concrete types and returns exact lookup results, canonical key sets, and cardinality.
/// Arrange: an empty FirstFinderStageCallDepsParams and a populated FirstFinderStageCallDepsParams registering Bootstrap.
/// Act: construct both via FirstFinderStageCallDeps::from_members, clone the populated deps, and query get, contains, registered_identifiers, len, and is_empty.
/// Assert: empty deps reports len 0, is_empty true, get None, contains false, empty key set; populated deps and its clone report len 1, is_empty false, get Some, contains true, and key set {Bootstrap}; Send + Sync bounds hold.
#[test]
fn call_deps_from_members_and_accessors_reflect_empty_and_populated_maps() {
    // Arrange
    assert_send_sync::<FirstFinderStageCallDepsParams>();
    assert_send_sync::<FirstFinderStageCallDeps>();
    let empty_params = FirstFinderStageCallDepsParams {
        members: BTreeMap::new(),
    };
    let populated_params = FirstFinderStageCallDepsParams {
        members: BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            ScriptedStagePort::returning_foreground_served(),
        )]),
    };

    // Act
    let empty = FirstFinderStageCallDeps::from_members(empty_params);
    let populated = FirstFinderStageCallDeps::from_members(populated_params);
    let cloned = populated.clone();

    // Assert
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.contains(FirstFinderStageIdentifier::Bootstrap));
    assert!(empty.get(FirstFinderStageIdentifier::Bootstrap).is_none());
    assert_eq!(empty.registered_identifiers(), BTreeSet::new());

    assert!(!populated.is_empty());
    assert_eq!(populated.len(), 1);
    assert!(populated.contains(FirstFinderStageIdentifier::Bootstrap));
    assert!(
        populated
            .get(FirstFinderStageIdentifier::Bootstrap)
            .is_some()
    );
    assert_eq!(
        populated.registered_identifiers(),
        BTreeSet::from([FirstFinderStageIdentifier::Bootstrap])
    );
    assert_eq!(cloned.len(), 1);
    assert_eq!(
        cloned.registered_identifiers(),
        BTreeSet::from([FirstFinderStageIdentifier::Bootstrap])
    );
} // call_deps_from_members_and_accessors_reflect_empty_and_populated_maps

/// Covers: CR-05@v3, BRANCH-CALL-DIAGNOSTICS-SECRET-FREE
/// Contract: Debug formatting across call deps and all move-only contract case and payload structs renders only closed identifier spellings, form descriptors, and counts with zero concrete type leakage and zero raw secret bytes.
/// Arrange: canary secret byte 0xA7 placed into DurableBootstrap transient secrets inside every move-only contract case/payload struct alongside populated FirstFinderStageCallDepsParams, FirstFinderStageCallDeps, and FirstFinderStageContractDeps.
/// Act: format all nine structs with std::fmt::Debug.
/// Assert: CallDeps/Params/ContractDeps render "bootstrap" and omit "ScriptedStagePort"; all contract case and payload Debug strings omit canary byte runs ("a7a7a7a7", "167, 167, 167") and render structured field names.
#[test]
fn call_and_contract_debug_diagnostics_are_secret_free() {
    // Arrange
    let canary_byte = 0xA7_u8;
    let hex_canary = "a7a7a7a7";
    let dec_canary = "167, 167, 167";
    let params_with_member = FirstFinderStageCallDepsParams {
        members: BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            ScriptedStagePort::returning_foreground_served(),
        )]),
    };
    let deps_with_member =
        build_deps_with_bootstrap(ScriptedStagePort::returning_foreground_served());
    let contract_deps = build_first_finder_stage_contract_deps(
        &deps_with_member,
        FirstFinderStageContractDepsOverrides,
    );
    let empty_deps =
        build_first_finder_stage_call_deps(FirstFinderStageCallDepsOverrides::default());

    let producer_case = build_first_finder_stage_producer_contract_case(
        FirstFinderStageProducerContractCaseOverrides {
            payload: Some(build_durable_payload_with_canary_secrets(canary_byte)),
            ..FirstFinderStageProducerContractCaseOverrides::default()
        },
    );
    let producer_payload = build_first_finder_stage_producer_contract_payload(
        FirstFinderStageProducerContractPayloadOverrides {
            cases: Some(vec![build_first_finder_stage_producer_contract_case(
                FirstFinderStageProducerContractCaseOverrides {
                    payload: Some(build_durable_payload_with_canary_secrets(canary_byte)),
                    ..FirstFinderStageProducerContractCaseOverrides::default()
                },
            )]),
        },
    );
    let unaccepted_invocation = build_first_finder_stage_unaccepted_invocation(
        FirstFinderStageUnacceptedInvocationOverrides {
            payload: Some(build_durable_payload_with_canary_secrets(canary_byte)),
            ..FirstFinderStageUnacceptedInvocationOverrides::default()
        },
    );
    let unaccepted_case = build_first_finder_stage_unaccepted_form_case(
        FirstFinderStageUnacceptedFormCaseOverrides {
            runtime_invocation: Some(Some(build_first_finder_stage_unaccepted_invocation(
                FirstFinderStageUnacceptedInvocationOverrides {
                    payload: Some(build_durable_payload_with_canary_secrets(canary_byte)),
                    ..FirstFinderStageUnacceptedInvocationOverrides::default()
                },
            ))),
            ..FirstFinderStageUnacceptedFormCaseOverrides::default()
        },
    );
    let malformed_case = build_first_finder_stage_malformed_input_case(
        FirstFinderStageMalformedInputCaseOverrides {
            payload: Some(build_durable_payload_with_canary_secrets(canary_byte)),
            ..FirstFinderStageMalformedInputCaseOverrides::default()
        },
    );
    let consumer_payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            accepted_cases: Some(vec![build_first_finder_stage_producer_contract_case(
                FirstFinderStageProducerContractCaseOverrides {
                    payload: Some(build_durable_payload_with_canary_secrets(canary_byte)),
                    ..FirstFinderStageProducerContractCaseOverrides::default()
                },
            )]),
            malformed_value_cases: Some(vec![build_first_finder_stage_malformed_input_case(
                FirstFinderStageMalformedInputCaseOverrides {
                    payload: Some(build_durable_payload_with_canary_secrets(canary_byte)),
                    ..FirstFinderStageMalformedInputCaseOverrides::default()
                },
            )]),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );

    // Act
    let deps_params_dbg = format!("{params_with_member:?}");
    let deps_dbg = format!("{deps_with_member:?}");
    let empty_deps_dbg = format!("{empty_deps:?}");
    let contract_deps_dbg = format!("{contract_deps:?}");
    let producer_case_dbg = format!("{producer_case:?}");
    let producer_payload_dbg = format!("{producer_payload:?}");
    let unaccepted_inv_dbg = format!("{unaccepted_invocation:?}");
    let unaccepted_case_dbg = format!("{unaccepted_case:?}");
    let malformed_case_dbg = format!("{malformed_case:?}");
    let consumer_payload_dbg = format!("{consumer_payload:?}");

    // Assert
    for rendered in [&deps_params_dbg, &deps_dbg, &contract_deps_dbg] {
        assert!(rendered.contains("bootstrap"));
        assert!(!rendered.contains("ScriptedStagePort"));
    }
    assert!(empty_deps_dbg.contains("FirstFinderStageCallDeps"));
    assert!(empty_deps_dbg.contains("[]"));
    for rendered in [
        &producer_case_dbg,
        &producer_payload_dbg,
        &unaccepted_inv_dbg,
        &unaccepted_case_dbg,
        &malformed_case_dbg,
        &consumer_payload_dbg,
    ] {
        assert!(!rendered.to_ascii_lowercase().contains(hex_canary));
        assert!(!rendered.contains(dec_canary));
    }
    assert!(producer_payload_dbg.contains("case_count: 1"));
    assert!(consumer_payload_dbg.contains("accepted_case_count: 1"));
    assert!(consumer_payload_dbg.contains("unaccepted_form_case_count: 1"));
    assert!(consumer_payload_dbg.contains("boundary_bound_case_count: 1"));
    assert!(consumer_payload_dbg.contains("malformed_value_case_count: 1"));
} // call_and_contract_debug_diagnostics_are_secret_free
