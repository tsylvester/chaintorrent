//! Unit tests for deterministic fixed-order just-out-of-bounds `V1` wire-frame fixture builders.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapperError,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use super::interface::{
    MAX_LIFECYCLE_COMMAND_ENCODED_BYTES, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_products::LifecycleCommandView;
use super::mock_products::{
    LifecycleAuthorizationReceiptParamsOverrides, LifecycleAuthorizationViewOverrides,
    LifecycleCommandProductReceiptParamsOverrides, LifecycleLockCommandViewOverrides,
    LifecycleServiceCommandViewOverrides, build_lifecycle_authorization_receipt_params,
    build_lifecycle_authorization_view, build_lifecycle_command_product_receipt_params,
    build_lifecycle_lock_command_view, build_lifecycle_service_command_view,
};
use super::mock_wire_fixtures::{
    build_out_of_bounds_lifecycle_command_products,
    build_out_of_bounds_single_use_lifecycle_authorizations,
};

fn expected_unit_name_cases(expected_len: usize) -> Vec<(usize, LifecycleDeclarationError)> {
    vec![
        (
            expected_len,
            LifecycleDeclarationError::InvalidUnitName { byte_length: 0 },
        ),
        (
            expected_len,
            LifecycleDeclarationError::InvalidUnitName { byte_length: 65 },
        ),
        (
            expected_len,
            LifecycleDeclarationError::InvalidUnitName { byte_length: 4 },
        ),
        (
            expected_len,
            LifecycleDeclarationError::NonCanonicalUnitNamePadding,
        ),
    ]
}

const fn public_nonce_form(declared_byte_length: usize) -> SingleUseFormDescriptor {
    SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length,
    }
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-TEST-SUPPORT-OUT-OF-BOUNDS-WIRE-FIXTURES
/// Contract: build_out_of_bounds_lifecycle_command_products and build_out_of_bounds_single_use_lifecycle_authorizations emit deterministic fixed-order out-of-bounds V1 wire fixtures where every element is refused by decode_receipt with the exact declared LifecycleDeclarationError.
/// Arrange: valid lock and service command views (both EvmBytes20 and ProtocolBytes64) and valid authorization views (both EvmBytes20 and ProtocolBytes64).
/// Act: generate all out-of-bounds command and authorization fixture vectors and decode each fixture under base_view.form_descriptor().
/// Assert: fixture counts, frame lengths, and exact decode_receipt refusal errors match the declared emission order at every index.
#[test]
fn build_out_of_bounds_wire_fixtures_emit_exact_fixed_order_refusals() {
    // Arrange
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let command_views = [
        LifecycleCommandView::SingleInstanceLock(build_lifecycle_lock_command_view(
            LifecycleLockCommandViewOverrides::default(),
        )),
        LifecycleCommandView::SingleInstanceLock(build_lifecycle_lock_command_view(
            LifecycleLockCommandViewOverrides {
                owner_principal: Some(proto_principal.clone()),
                ..Default::default()
            },
        )),
        LifecycleCommandView::DaemonService(build_lifecycle_service_command_view(
            LifecycleServiceCommandViewOverrides::default(),
        )),
        LifecycleCommandView::DaemonService(build_lifecycle_service_command_view(
            LifecycleServiceCommandViewOverrides {
                owner_principal: Some(proto_principal.clone()),
                ..Default::default()
            },
        )),
    ];
    let auth_views = [
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default()),
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides {
            owner_principal: Some(proto_principal),
            ..Default::default()
        }),
    ];

    // Act
    let command_results: Vec<_> = command_views
        .iter()
        .map(|base_view| {
            let form = base_view.form_descriptor();
            let is_service = matches!(base_view, LifecycleCommandView::DaemonService(_));
            let decoded: Vec<_> = build_out_of_bounds_lifecycle_command_products(base_view)
                .into_iter()
                .map(|fixture| {
                    let actual_form = fixture.form_descriptor();
                    let actual_len = fixture.encoded_bytes().len();
                    let outcome =
                        fixture.decode_receipt(build_lifecycle_command_product_receipt_params(
                            LifecycleCommandProductReceiptParamsOverrides {
                                accepted_form: Some(form),
                            },
                        ));
                    (actual_form, actual_len, outcome)
                })
                .collect();
            (form, is_service, decoded)
        })
        .collect();

    let auth_results: Vec<_> = auth_views
        .iter()
        .map(|base_view| {
            let form = base_view.form_descriptor();
            let decoded: Vec<_> =
                build_out_of_bounds_single_use_lifecycle_authorizations(base_view)
                    .into_iter()
                    .map(|fixture| {
                        let actual_form = fixture.form_descriptor();
                        let actual_len = fixture.encoded_bytes().len();
                        let outcome =
                            fixture.decode_receipt(build_lifecycle_authorization_receipt_params(
                                LifecycleAuthorizationReceiptParamsOverrides {
                                    accepted_form: Some(form),
                                    expected_command: Some(None),
                                },
                            ));
                        (actual_form, actual_len, outcome)
                    })
                    .collect();
            (form, decoded)
        })
        .collect();

    // Assert
    for (form, is_service, decoded) in command_results {
        let expected_len = form.encoded_byte_length();
        let mut expected_cases = expected_unit_name_cases(expected_len);
        expected_cases.extend([
            (
                expected_len,
                LifecycleDeclarationError::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::ZeroFencingToken,
                ),
            ),
            (
                expected_len,
                if is_service {
                    LifecycleDeclarationError::OperationDeadlineOutOfBounds {
                        operation_deadline_millis: MIN_LIFECYCLE_DEADLINE_MILLIS - 1,
                    }
                } else {
                    LifecycleDeclarationError::LeaseTtlOutOfBounds {
                        lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS - 1,
                    }
                },
            ),
            (
                expected_len,
                if is_service {
                    LifecycleDeclarationError::OperationDeadlineOutOfBounds {
                        operation_deadline_millis: MAX_LIFECYCLE_DEADLINE_MILLIS + 1,
                    }
                } else {
                    LifecycleDeclarationError::LeaseTtlOutOfBounds {
                        lease_ttl_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS + 1,
                    }
                },
            ),
            (
                expected_len - 1,
                LifecycleDeclarationError::InvalidEncodedFrameLength {
                    expected_bytes: expected_len,
                    actual_bytes: expected_len - 1,
                },
            ),
            (
                expected_len + 1,
                LifecycleDeclarationError::InvalidEncodedFrameLength {
                    expected_bytes: expected_len,
                    actual_bytes: expected_len + 1,
                },
            ),
            (
                MAX_LIFECYCLE_COMMAND_ENCODED_BYTES + 1,
                LifecycleDeclarationError::EncodedFrameExceedsMaximum {
                    actual_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES + 1,
                    max_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
                },
            ),
        ]);

        assert_eq!(decoded.len(), expected_cases.len());
        for ((actual_form, actual_len, outcome), (expected_frame_len, expected_err)) in
            decoded.into_iter().zip(expected_cases)
        {
            assert_eq!(actual_form, form);
            assert_eq!(actual_len, expected_frame_len);
            assert_eq!(outcome, Err(expected_err));
        }
    }

    for (form, decoded) in auth_results {
        let expected_len = form.encoded_byte_length();
        let mut expected_cases = expected_unit_name_cases(expected_len);
        expected_cases.extend([
            (
                expected_len,
                LifecycleDeclarationError::ZeroConfirmationNonce,
            ),
            (
                expected_len,
                LifecycleDeclarationError::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::ZeroFencingToken,
                ),
            ),
            (expected_len, LifecycleDeclarationError::ZeroTimestamp),
            (
                expected_len - 1,
                LifecycleDeclarationError::SingleUseWrapper(
                    SingleUseWrapperError::ReceiptFormMismatch {
                        expected_form: public_nonce_form(expected_len),
                        actual_form: public_nonce_form(expected_len - 1),
                    },
                ),
            ),
            (
                expected_len + 1,
                LifecycleDeclarationError::SingleUseWrapper(
                    SingleUseWrapperError::ReceiptFormMismatch {
                        expected_form: public_nonce_form(expected_len),
                        actual_form: public_nonce_form(expected_len + 1),
                    },
                ),
            ),
        ]);

        assert_eq!(decoded.len(), expected_cases.len());
        for ((actual_form, actual_len, outcome), (expected_frame_len, expected_err)) in
            decoded.into_iter().zip(expected_cases)
        {
            assert_eq!(actual_form, form);
            assert_eq!(actual_len, expected_frame_len);
            assert_eq!(outcome, Err(expected_err));
        }
    }
} // build_out_of_bounds_wire_fixtures_emit_exact_fixed_order_refusals
