//! Unit tests for concrete-independent [`crate::error::IdentityError`] refusal, opaque member-source downcasting, and single-use recovery propagation across [`IIdentityPort`].

use std::error::Error as _;
use std::sync::Mutex;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    IdentityCallPayload, IdentityCallPayloadOverrides, IdentityCapabilityLayer,
    IdentityOperationKind, IdentityPortParams, IdentityPortParamsOverrides, IdentitySlotIdentifier,
    build_identity_call_payload, build_identity_port_params,
};
use crate::error::{
    IdentityDisposition, IdentityRecoverableDisposition,
    IdentityRecoverableMemberSourceErrorParamsOverrides, IdentityRecoverableRefusalDetail,
    IdentityRecoverableRefusalErrorParamsOverrides, IdentityRecoveryAction, IdentityRefusalDetail,
    StubIdentityMemberError, StubIdentityMemberErrorOverrides, build_identity_error,
    build_identity_member_source_error, build_stub_identity_member_error,
};

use super::interface::IIdentityPort;
use super::interface_types::IdentityPortCallFuture;
use super::test::poll_immediate;

enum RefusalMode {
    PreDecodeReceiptRefusal,
    OpaqueMemberSourceFailure { reason: String },
}

struct RefusingIdentityPort {
    mode: RefusalMode,
    unconsumed_single_use: Mutex<Option<SingleUseWrapper>>,
}

impl IIdentityPort for RefusingIdentityPort {
    fn invoke<'a>(
        &'a self,
        params: IdentityPortParams,
        _payload: IdentityCallPayload,
    ) -> IdentityPortCallFuture<'a> {
        let taken_wrapper = self
            .unconsumed_single_use
            .lock()
            .expect("test mutex not poisoned")
            .take();
        let unconsumed_inputs = taken_wrapper.into_iter().collect::<Vec<_>>();
        let operation = params.plan_params.operation;
        let error = match &self.mode {
            RefusalMode::PreDecodeReceiptRefusal => {
                build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
                    disposition: Some(IdentityRecoverableDisposition::ValueRefusal),
                    operation: Some(operation),
                    capability_layer: Some(IdentityCapabilityLayer::PrincipalAccount),
                    recovery_action: Some(IdentityRecoveryAction::ProvideAcceptedSlotForm),
                    detail: Some(IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IdentitySlotIdentifier::Principal,
                    }),
                    unconsumed_single_use_inputs: Some(unconsumed_inputs),
                })
            }
            RefusalMode::OpaqueMemberSourceFailure { reason } => {
                build_identity_member_source_error(
                    IdentityRecoverableMemberSourceErrorParamsOverrides {
                        disposition: Some(IdentityRecoverableDisposition::PreEffectFailure),
                        operation: Some(operation),
                        capability_layer: Some(IdentityCapabilityLayer::PostQuantumAnchor),
                        recovery_action: Some(IdentityRecoveryAction::InspectMemberDiagnostic),
                        member_source: Some(Box::new(build_stub_identity_member_error(
                            StubIdentityMemberErrorOverrides {
                                reason: Some(reason.clone()),
                            },
                        ))),
                        unconsumed_single_use_inputs: Some(unconsumed_inputs),
                    },
                )
            }
        };
        Box::pin(async move { Err(error) })
    }
}

/// Covers: IW-01, IW-03, PC-01, PC-02, S42
/// Contract: IIdentityPort::invoke propagates concrete-independent pre-decode ValueRefusal IdentityError with ReceiptFormRefusal, secret-free Display/Debug diagnostics, and exact move-recovery of unconsumed SingleUseWrapper inputs.
/// Arrange: a RefusingIdentityPort in PreDecodeReceiptRefusal mode holding a secret-backed SingleUseWrapper with a distinctive ASCII secret marker, dispatched through &dyn IIdentityPort alongside an expected whole IdentityError and expected SingleUseWrapper.
/// Act: invoke &dyn IIdentityPort, inspect Display and Debug text, compare whole outer IdentityError, and extract unconsumed single-use wrappers via into_unconsumed_single_use_inputs().
/// Assert: outer IdentityError equals the expected ValueRefusal ReceiptFormRefusal whole, Display and Debug omit the secret marker bytes, and extracted SingleUseWrapper equals the original wrapper under constant-time equality.
#[test]
fn i_identity_port_propagates_pre_decode_receipt_form_refusal_with_single_use_recovery_and_secret_free_diagnostics()
 {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_marker = b"RAW_IDENTITY_SECRET_MARKER_32LEN".to_vec();
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let passed_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(single_use_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(secret_marker.clone()),
            },
        ))),
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(single_use_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(secret_marker.clone()),
            },
        ))),
    });
    let implementer = RefusingIdentityPort {
        mode: RefusalMode::PreDecodeReceiptRefusal,
        unconsumed_single_use: Mutex::new(Some(passed_wrapper)),
    };
    let port: &dyn IIdentityPort = &implementer;
    let params = build_identity_port_params(IdentityPortParamsOverrides::default());
    let payload = build_identity_call_payload(IdentityCallPayloadOverrides::default());
    let expected_error = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
        disposition: Some(IdentityRecoverableDisposition::ValueRefusal),
        operation: Some(IdentityOperationKind::BindPublisherAuthority),
        capability_layer: Some(IdentityCapabilityLayer::PrincipalAccount),
        recovery_action: Some(IdentityRecoveryAction::ProvideAcceptedSlotForm),
        detail: Some(IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
            expected_slot: IdentitySlotIdentifier::Principal,
        }),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(secret_marker),
                    },
                ))),
            },
        )]),
    });

    // Act
    let actual_error = poll_immediate(port.invoke(params, payload))
        .expect_err("RefusingIdentityPort returns ValueRefusal IdentityError");
    let display_text = actual_error.to_string();
    let debug_text = format!("{actual_error:?}");

    // Assert
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.disposition(),
        IdentityDisposition::ValueRefusal
    );
    assert_eq!(
        actual_error.refusal_detail(),
        Some(&IdentityRefusalDetail::ReceiptFormRefusal {
            expected_slot: IdentitySlotIdentifier::Principal,
        })
    );
    assert!(!display_text.contains("RAW_IDENTITY_SECRET_MARKER"));
    assert!(!debug_text.contains("RAW_IDENTITY_SECRET_MARKER"));
    let recovered = actual_error.into_unconsumed_single_use_inputs();
    assert_eq!(recovered, vec![expected_wrapper]);
} // i_identity_port_propagates_pre_decode_receipt_form_refusal_with_single_use_recovery_and_secret_free_diagnostics

/// Covers: IW-01, IW-03, PC-01, PC-02, S42
/// Contract: IIdentityPort::invoke propagates concrete-independent PreEffectFailure IdentityError carrying a uniquely owned opaque BoxedIdentityMemberError source, preserving reference downcasting, std::error::Error::source chaining, and unconsumed SingleUseWrapper recovery.
/// Arrange: a RefusingIdentityPort in OpaqueMemberSourceFailure mode carrying a StubIdentityMemberError and a secret-backed SingleUseWrapper, dispatched through &dyn IIdentityPort alongside expected outer and concrete member errors.
/// Act: invoke &dyn IIdentityPort, compare whole outer IdentityError, recover StubIdentityMemberError via downcast_member_source_ref and Error::source, and extract unconsumed SingleUseWrapper inputs.
/// Assert: outer IdentityError equals the expected PreEffectFailure error whole, both downcast_member_source_ref and Error::source recover the exact StubIdentityMemberError, and extracted SingleUseWrapper equals the original wrapper.
#[test]
fn i_identity_port_propagates_opaque_member_source_failure_preserving_downcast_and_single_use_recovery()
 {
    // Arrange
    let expected_member_error =
        build_stub_identity_member_error(StubIdentityMemberErrorOverrides {
            reason: Some("port-concrete-pre-effect-diagnostic".to_owned()),
        });
    let expected_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let passed_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let implementer = RefusingIdentityPort {
        mode: RefusalMode::OpaqueMemberSourceFailure {
            reason: expected_member_error.reason.clone(),
        },
        unconsumed_single_use: Mutex::new(Some(passed_wrapper)),
    };
    let port: &dyn IIdentityPort = &implementer;
    let params = build_identity_port_params(IdentityPortParamsOverrides::default());
    let payload = build_identity_call_payload(IdentityCallPayloadOverrides::default());
    let expected_outer_error =
        build_identity_member_source_error(IdentityRecoverableMemberSourceErrorParamsOverrides {
            disposition: Some(IdentityRecoverableDisposition::PreEffectFailure),
            operation: Some(IdentityOperationKind::BindPublisherAuthority),
            capability_layer: Some(IdentityCapabilityLayer::PostQuantumAnchor),
            recovery_action: Some(IdentityRecoveryAction::InspectMemberDiagnostic),
            member_source: Some(Box::new(expected_member_error.clone())),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            )]),
        });

    // Act
    let actual_error = poll_immediate(port.invoke(params, payload))
        .expect_err("RefusingIdentityPort returns PreEffectFailure IdentityError");
    let downcast_via_method = actual_error.downcast_member_source_ref::<StubIdentityMemberError>();
    let downcast_via_std_source = actual_error
        .source()
        .and_then(|source| source.downcast_ref::<StubIdentityMemberError>());

    // Assert
    assert_eq!(actual_error, expected_outer_error);
    assert_eq!(
        actual_error.disposition(),
        IdentityDisposition::PreEffectFailure
    );
    assert!(actual_error.has_member_source());
    assert_eq!(downcast_via_method, Some(&expected_member_error));
    assert_eq!(downcast_via_std_source, Some(&expected_member_error));
    let recovered = actual_error.into_unconsumed_single_use_inputs();
    assert_eq!(recovered, vec![expected_wrapper]);
} // i_identity_port_propagates_opaque_member_source_failure_preserving_downcast_and_single_use_recovery
