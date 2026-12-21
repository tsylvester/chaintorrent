//! Unit tests for secret-free `Debug` formatting, test-gated `PartialEq`, and `ICustodyPort` `Send + Sync` object safety and future dispatch.

use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    CustodyBlobHeaderOverrides, CustodyIdentifier, CustodyOperationKind, DeviceRole,
    build_custody_blob_header,
};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet, PreCustodyDisposition,
    PreCustodyRefusalDetail,
};

use super::interface::{
    CustodiedMaterialView, CustodyCallFuture, CustodyFamilyInput, CustodyFamilyOutput,
    CustodyInvocationEnvelope, CustodyPortParams, CustodyPortPayload, ICustodyPort,
};
use super::mock::{
    CustodyPortParamsOverrides, CustodyPortPayloadOverrides,
    PersistEntitlementEnvelopeRequestOverrides, ProvisionRootAuthorityRequestOverrides,
    ReadCustodiedMaterialResponseOverrides, build_custody_port_params, build_custody_port_payload,
    build_persist_entitlement_envelope_request, build_provision_root_authority_request,
    build_read_custodied_material_response,
};

fn assert_send_sync<T: Send + Sync + ?Sized>() {}

/// Covers: CR-07, BRANCH-DIAGNOSTIC-DEBUG-DESCRIPTOR-ONLY
/// Contract: Debug formatting of secret- and single-use-bearing payloads, inputs, views, and outputs renders closed form descriptors without emitting raw secret bytes, and test PartialEq compares wrapped secret payloads deterministically.
/// Arrange: secret-bearing ProvisionRootAuthority CustodyPortPayload, single-use PersistEntitlementEnvelope CustodyFamilyInput, and ReadCustodiedMaterial CustodyFamilyOutput containing ASCII canary secret bytes, plus equal and differing pairs.
/// Act: format each container via Debug and compare equal vs differing pairs with PartialEq.
/// Assert: every Debug string omits the raw ASCII canary markers while containing form-descriptor names, equal pairs compare equal, and differing secret-byte pairs compare unequal.
#[test]
fn secret_bearing_boundary_types_format_descriptor_only_debug_and_compare_under_test_eq() {
    // Arrange
    let canary_a = b"CANARY_HOLDER_SEED_ALPHA_0123456".to_vec();
    let canary_b = b"CANARY_HOLDER_SEED_BRAVO_9876543".to_vec();
    let nonce_canary = b"CANARY_PRESENCE_NONCE_0123456789".to_vec();
    let holder_seed_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(canary_a.clone()),
    });
    let holder_seed_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(canary_b),
    });

    let payload_a1 = build_custody_port_payload(CustodyPortPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(holder_seed_a.clone()),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let payload_a2 = build_custody_port_payload(CustodyPortPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(holder_seed_a),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let payload_b = build_custody_port_payload(CustodyPortPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(holder_seed_b),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let nonce_input = CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
        build_persist_entitlement_envelope_request(PersistEntitlementEnvelopeRequestOverrides {
            presence_confirmation_nonce: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 32,
                    }),
                    material: Some(SingleUseMaterial::Public(nonce_canary)),
                },
            ))),
            ..Default::default()
        }),
    ));
    let output_a = CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
        build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides {
            device_role: Some(DeviceRole::Root),
            material: Some(CustodiedMaterialView::HolderSeed {
                blob_header: build_custody_blob_header(CustodyBlobHeaderOverrides::default()),
                holder_seed: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(canary_a),
                }),
            }),
        }),
    ));

    // Act
    let debug_payload = format!("{payload_a1:?}");
    let debug_nonce = format!("{nonce_input:?}");
    let debug_output = format!("{output_a:?}");
    let eq_same = payload_a1 == payload_a2;
    let eq_diff = payload_a1 == payload_b;

    // Assert
    assert!(!debug_payload.contains("CANARY_HOLDER_SEED_ALPHA"));
    assert!(debug_payload.contains("holder_seed"));
    assert!(!debug_nonce.contains("CANARY_PRESENCE_NONCE"));
    assert!(debug_nonce.contains("presence_confirmation_nonce"));
    assert!(!debug_output.contains("CANARY_HOLDER_SEED_ALPHA"));
    assert!(debug_output.contains("holder_seed"));
    assert!(eq_same);
    assert!(!eq_diff);
} // secret_bearing_boundary_types_format_descriptor_only_debug_and_compare_under_test_eq

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-RECOVER-UNCONSUMED-HOLDER-AND-AUTHORITY-SECRETS
/// Contract: ICustodyPort is Send + Sync dynamically dispatchable and returns a boxed Send CustodyCallFuture resolving to CustodyPortReturn while preserving unconsumed secret wrappers by move on pre-custody refusal.
/// Arrange: an Arc<dyn ICustodyPort> test implementer returning a pre-custody CustodyError with recovered unconsumed wrappers over a built ProvisionRootAuthority payload carrying an explicit HolderSeed wrapper.
/// Act: invoke the port via Arc<dyn ICustodyPort> and poll the returned CustodyCallFuture.
/// Assert: dyn ICustodyPort is Send + Sync, polling yields the exact whole CustodyError, and into_unconsumed_inputs recovers the exact HolderSeed wrapper intact.
#[test]
fn custody_port_trait_is_object_safe_send_sync_and_dispatches_send_future() {
    struct RefusingPort;

    impl ICustodyPort for RefusingPort {
        fn invoke<'a>(
            &'a self,
            params: CustodyPortParams,
            payload: CustodyPortPayload,
        ) -> CustodyCallFuture<'a> {
            Box::pin(async move {
                let key = payload.idempotency_key;
                let unconsumed_inputs = payload.into_unconsumed_inputs();
                Err(CustodyError::new(CustodyErrorInfallibleParams {
                    member_identifier: Some(CustodyIdentifier::Keyring),
                    operation_kind: Some(params.plan_params.operation_kind()),
                    spec: CustodyErrorSpec::PreCustodyRefusal {
                        disposition: PreCustodyDisposition::ValueRefusal,
                        detail: PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
                        unconsumed_inputs,
                    },
                }))
            })
        }
    }

    // Arrange
    assert_send_sync::<dyn ICustodyPort>();
    let port: Arc<dyn ICustodyPort> = Arc::new(RefusingPort);
    let params = build_custody_port_params(CustodyPortParamsOverrides::default());
    let holder_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x7E_u8; 32]),
    });
    let payload = build_custody_port_payload(CustodyPortPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(holder_seed.clone()),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let expected_key = payload.idempotency_key;
    let expected_unconsumed =
        CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
            slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                holder_seed: Some(holder_seed.clone()),
                signing_secret: None,
                pq_anchor_secret: None,
                publisher_seed: None,
            },
        });
    let expected_error = CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(CustodyIdentifier::Keyring),
        operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
        spec: CustodyErrorSpec::PreCustodyRefusal {
            disposition: PreCustodyDisposition::ValueRefusal,
            detail: PreCustodyRefusalDetail::MissingInFlightResumeRecord { key: expected_key },
            unconsumed_inputs: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                        holder_seed: Some(holder_seed),
                        signing_secret: None,
                        pq_anchor_secret: None,
                        publisher_seed: None,
                    },
                },
            ),
        },
    });

    // Act
    let mut future = port.invoke(params, payload);
    let mut cx = Context::from_waker(Waker::noop());
    let outcome = match future.as_mut().poll(&mut cx) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("ready test future unexpectedly pending"),
    };

    // Assert
    let err = outcome.expect_err("refusing port returns pre-custody CustodyError");
    assert_eq!(err, expected_error);
    assert_eq!(err.into_unconsumed_inputs(), expected_unconsumed);
} // custody_port_trait_is_object_safe_send_sync_and_dispatches_send_future
