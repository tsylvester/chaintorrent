//! Unit tests for `LifecycleCommandProduct` encoding and receipt decoding.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};

use super::interface::{
    LifecycleDeclarationDomain, LifecycleHostPlatform, LifecycleLockScope, LifecyclePrivilegeScope,
    MAX_LIFECYCLE_COMMAND_ENCODED_BYTES, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
    VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::LifecycleCommandFormDescriptor;
use super::interface_products::{LifecycleCommandProduct, LifecycleCommandView};
use super::mock_products::{
    LifecycleCommandProductConstructorParamsOverrides,
    LifecycleCommandProductReceiptParamsOverrides, LifecycleLockCommandViewOverrides,
    LifecycleServiceCommandViewOverrides, build_lifecycle_command_product,
    build_lifecycle_command_product_constructor_params,
    build_lifecycle_command_product_receipt_params, build_lifecycle_lock_command_view,
    build_lifecycle_service_command_view, wrap_untrusted_lifecycle_command_bytes,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-COMMAND-PRODUCT-ENCODE-FORM-MISMATCH
/// Contract: LifecycleCommandProduct::try_new refuses descriptor/view mismatch and non-PlaintextPublic daemon binary commitments.
/// Arrange: a valid lock command view paired with a DaemonService descriptor, and a DaemonService view carrying a Ciphertext MerkleRootProduct.
/// Act: invoke LifecycleCommandProduct::try_new on both inputs.
/// Assert: returns CommandFormMismatch and UnsupportedBinaryMerkleRootForm with exact descriptors.
#[test]
fn command_product_try_new_refuses_form_mismatch_and_non_plaintext_binary_root() {
    // Arrange
    let lock_view = LifecycleCommandView::SingleInstanceLock(build_lifecycle_lock_command_view(
        LifecycleLockCommandViewOverrides::default(),
    ));
    let wrong_form = LifecycleCommandFormDescriptor::DaemonService {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    };
    let bad_root_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bad_binary_product =
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(bad_root_form),
            ..Default::default()
        });
    let bad_svc_view = LifecycleCommandView::DaemonService(build_lifecycle_service_command_view(
        LifecycleServiceCommandViewOverrides {
            binary_commitment: Some(bad_binary_product),
            ..Default::default()
        },
    ));

    // Act
    let mismatch_err =
        LifecycleCommandProduct::try_new(build_lifecycle_command_product_constructor_params(
            LifecycleCommandProductConstructorParamsOverrides {
                form_descriptor: Some(wrong_form),
                view: Some(lock_view.clone()),
            },
        ));
    let root_err =
        LifecycleCommandProduct::try_new(build_lifecycle_command_product_constructor_params(
            LifecycleCommandProductConstructorParamsOverrides {
                form_descriptor: Some(wrong_form),
                view: Some(bad_svc_view),
            },
        ));

    // Assert
    assert_eq!(
        mismatch_err,
        Err(LifecycleDeclarationError::CommandFormMismatch {
            expected_form: wrong_form,
            actual_form: lock_view.form_descriptor(),
        })
    );
    assert_eq!(
        root_err,
        Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
            actual_form: bad_root_form,
        })
    );
} // command_product_try_new_refuses_form_mismatch_and_non_plaintext_binary_root

/// Covers: SI-06@v2, IC-03@v2, BRANCH-COMMAND-PRODUCT-ENCODE-DOMAIN-OR-UPSTREAM-REFUSAL
/// Contract: LifecycleCommandProduct::try_new refuses out-of-bounds lease TTL and operation deadline values.
/// Arrange: lock views with lease_ttl_millis below floor and above ceiling, and service views with operation_deadline_millis below floor and above ceiling.
/// Act: invoke LifecycleCommandProduct::try_new on all four views.
/// Assert: returns exact LeaseTtlOutOfBounds and OperationDeadlineOutOfBounds errors.
#[test]
fn command_product_try_new_refuses_out_of_bounds_ttl_and_deadline() {
    // Arrange
    let low_ttl = build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides {
        lease_ttl_millis: Some(MIN_LIFECYCLE_LEASE_TTL_MILLIS - 1),
        ..Default::default()
    });
    let high_ttl = build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides {
        lease_ttl_millis: Some(MAX_LIFECYCLE_LEASE_TTL_MILLIS + 1),
        ..Default::default()
    });
    let low_deadline = build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
        operation_deadline_millis: Some(MIN_LIFECYCLE_DEADLINE_MILLIS - 1),
        ..Default::default()
    });
    let high_deadline =
        build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
            operation_deadline_millis: Some(MAX_LIFECYCLE_DEADLINE_MILLIS + 1),
            ..Default::default()
        });

    // Act
    let results: Vec<_> = [
        (
            LifecycleCommandView::SingleInstanceLock(low_ttl),
            LifecycleDeclarationError::LeaseTtlOutOfBounds {
                lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS - 1,
            },
        ),
        (
            LifecycleCommandView::SingleInstanceLock(high_ttl),
            LifecycleDeclarationError::LeaseTtlOutOfBounds {
                lease_ttl_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS + 1,
            },
        ),
        (
            LifecycleCommandView::DaemonService(low_deadline),
            LifecycleDeclarationError::OperationDeadlineOutOfBounds {
                operation_deadline_millis: MIN_LIFECYCLE_DEADLINE_MILLIS - 1,
            },
        ),
        (
            LifecycleCommandView::DaemonService(high_deadline),
            LifecycleDeclarationError::OperationDeadlineOutOfBounds {
                operation_deadline_millis: MAX_LIFECYCLE_DEADLINE_MILLIS + 1,
            },
        ),
    ]
    .into_iter()
    .map(|(view, expected)| {
        let form = view.form_descriptor();
        (
            LifecycleCommandProduct::try_new(build_lifecycle_command_product_constructor_params(
                LifecycleCommandProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(view),
                },
            )),
            expected,
        )
    })
    .collect();

    // Assert
    for (res, expected) in results {
        assert_eq!(res, Err(expected));
    }
} // command_product_try_new_refuses_out_of_bounds_ttl_and_deadline

/// Covers: SI-06@v2, IC-03@v2, BRANCH-COMMAND-PRODUCT-ENCODE-VALID, BRANCH-COMMAND-PRODUCT-DECODE-VALID
/// Contract: LifecycleCommandProduct::try_new and decode_receipt round-trip both SingleInstanceLock and DaemonService views identically.
/// Arrange: valid SingleInstanceLock and DaemonService command views.
/// Act: encode both via try_new and decode via decode_receipt under their matching form descriptors.
/// Assert: form_descriptor matches and decoded views equal the original views.
#[test]
fn command_product_round_trips_lock_and_service_commands() {
    // Arrange
    let lock_view = LifecycleCommandView::SingleInstanceLock(build_lifecycle_lock_command_view(
        LifecycleLockCommandViewOverrides::default(),
    ));
    let svc_view = LifecycleCommandView::DaemonService(build_lifecycle_service_command_view(
        LifecycleServiceCommandViewOverrides::default(),
    ));

    // Act
    let lock_prod =
        LifecycleCommandProduct::try_new(build_lifecycle_command_product_constructor_params(
            LifecycleCommandProductConstructorParamsOverrides {
                view: Some(lock_view.clone()),
                ..Default::default()
            },
        ))
        .expect("lock command must encode");
    let svc_prod =
        LifecycleCommandProduct::try_new(build_lifecycle_command_product_constructor_params(
            LifecycleCommandProductConstructorParamsOverrides {
                view: Some(svc_view.clone()),
                ..Default::default()
            },
        ))
        .expect("service command must encode");
    let decoded_lock = lock_prod.decode_receipt(build_lifecycle_command_product_receipt_params(
        LifecycleCommandProductReceiptParamsOverrides {
            accepted_form: Some(lock_prod.form_descriptor()),
        },
    ));
    let decoded_svc = svc_prod.decode_receipt(build_lifecycle_command_product_receipt_params(
        LifecycleCommandProductReceiptParamsOverrides {
            accepted_form: Some(svc_prod.form_descriptor()),
        },
    ));

    // Assert
    assert_eq!(lock_prod.form_descriptor(), lock_view.form_descriptor());
    assert_eq!(svc_prod.form_descriptor(), svc_view.form_descriptor());
    assert_eq!(decoded_lock, Ok(lock_view));
    assert_eq!(decoded_svc, Ok(svc_view));
} // command_product_round_trips_lock_and_service_commands

/// Covers: SI-06@v2, IC-03@v2, BRANCH-COMMAND-PRODUCT-DECODE-FORM-OR-FRAMING-REFUSAL, BRANCH-COMMAND-PRODUCT-DECODE-DOMAIN-REFUSAL
/// Contract: LifecycleCommandProduct::decode_receipt refuses descriptor mismatch, empty/over-ceiling/bad-version/wrong-length frames, non-canonical booleans, non-canonical unit-name padding, and unknown wire codes.
/// Arrange: valid command products and untrusted malformed command frames wrapped under valid form descriptors.
/// Act: invoke decode_receipt across every framing and domain corruption case.
/// Assert: every case returns the exact typed LifecycleDeclarationError variant.
#[test]
fn command_product_decode_receipt_refuses_framing_and_domain_corruptions() {
    // Arrange
    let lock_prod =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            view: Some(LifecycleCommandView::SingleInstanceLock(
                build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides::default()),
            )),
            ..Default::default()
        });
    let lock_form = lock_prod.form_descriptor();
    let svc_prod = build_lifecycle_command_product(
        LifecycleCommandProductConstructorParamsOverrides::default(),
    );
    let svc_form = svc_prod.form_descriptor();

    let mut bad_bool = svc_prod.encoding.clone();
    bad_bool[9] = 2_u8;
    let mut bad_pad = lock_prod.encoding.clone();
    bad_pad[6] = 1_u8;
    bad_pad[7] = b'a';
    bad_pad[8] = b'x';
    let mut bad_op = lock_prod.encoding.clone();
    bad_op[1] = 0_u8;

    // Act
    let lock_receipt = build_lifecycle_command_product_receipt_params(
        LifecycleCommandProductReceiptParamsOverrides {
            accepted_form: Some(lock_form),
        },
    );
    let svc_receipt = build_lifecycle_command_product_receipt_params(
        LifecycleCommandProductReceiptParamsOverrides {
            accepted_form: Some(svc_form),
        },
    );
    let form_mismatch = lock_prod.decode_receipt(svc_receipt);
    let empty_err =
        wrap_untrusted_lifecycle_command_bytes(lock_form, Vec::new()).decode_receipt(lock_receipt);
    let over_max_err = wrap_untrusted_lifecycle_command_bytes(
        lock_form,
        vec![1_u8; MAX_LIFECYCLE_COMMAND_ENCODED_BYTES + 1],
    )
    .decode_receipt(lock_receipt);
    let bad_ver_err = wrap_untrusted_lifecycle_command_bytes(
        lock_form,
        vec![9_u8; VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES],
    )
    .decode_receipt(lock_receipt);
    let bad_len_err = wrap_untrusted_lifecycle_command_bytes(lock_form, vec![1_u8; 10])
        .decode_receipt(lock_receipt);
    let bad_bool_err =
        wrap_untrusted_lifecycle_command_bytes(svc_form, bad_bool).decode_receipt(svc_receipt);
    let bad_pad_err =
        wrap_untrusted_lifecycle_command_bytes(lock_form, bad_pad).decode_receipt(lock_receipt);
    let bad_op_err =
        wrap_untrusted_lifecycle_command_bytes(lock_form, bad_op).decode_receipt(lock_receipt);

    // Assert
    assert_eq!(
        form_mismatch,
        Err(LifecycleDeclarationError::CommandFormMismatch {
            expected_form: svc_form,
            actual_form: lock_form,
        })
    );
    assert_eq!(
        empty_err,
        Err(LifecycleDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        over_max_err,
        Err(LifecycleDeclarationError::EncodedFrameExceedsMaximum {
            actual_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES + 1,
            max_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
        })
    );
    assert_eq!(
        bad_ver_err,
        Err(LifecycleDeclarationError::UnsupportedEncodingVersion { wire_code: 9_u8 })
    );
    assert_eq!(
        bad_len_err,
        Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
            expected_bytes: VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES,
            actual_bytes: 10,
        })
    );
    assert_eq!(
        bad_bool_err,
        Err(LifecycleDeclarationError::NonCanonicalBooleanByte { byte: 2_u8 })
    );
    assert_eq!(
        bad_pad_err,
        Err(LifecycleDeclarationError::NonCanonicalUnitNamePadding)
    );
    assert_eq!(
        bad_op_err,
        Err(LifecycleDeclarationError::UnknownWireCode {
            domain: LifecycleDeclarationDomain::OperationKind,
            wire_code: 0_u8,
        })
    );
} // command_product_decode_receipt_refuses_framing_and_domain_corruptions
