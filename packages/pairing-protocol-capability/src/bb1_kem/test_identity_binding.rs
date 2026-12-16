//! Unit tests for `IBb1KemCapability::bind_identity`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarHashError,
};
use pairing_capability::pairing_trait::{
    BN254_G1_EVM_BYTES, EncodePointParamsOverrides, GroupInspectParamsOverrides,
    GroupInspectPayloadOverrides, GroupScalarMulParamsOverrides, GroupScalarMulPayloadOverrides,
    GroupUnaryParamsOverrides, GroupUnaryPayloadOverrides, IPairingCapability,
    SCALAR_CANONICAL_BYTES, SourceGroupEncodingFormat, build_encode_point_params,
    build_group_inspect_params, build_group_inspect_payload, build_group_scalar_mul_params,
    build_group_scalar_mul_payload, build_group_unary_params, build_group_unary_payload,
};
use protocol_products::credential_forms::{
    BonehBoyenBn254ParameterSetMaterialViewOverrides, IdentityScope, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ParameterSetView,
    build_boneh_boyen_bn254_parameter_set_material_view, build_parameter_set_product,
};

use super::test_collaborators::TestCyclicPairingCapability;
use super::test_scalar_hasher::{TestHashFault, TestPolynomialScalarHasher};
use super::{
    Bb1BindIdentityParamsOverrides, Bb1BindIdentityPayloadOverrides, Bb1IdentityTarget,
    Bb1KemCapabilityConstructorParamsOverrides, Bb1KemError, Bb1PublicGeneratorsPayload,
    Bb1SetupParamsOverrides, Bb1SetupPayloadOverrides, IBb1KemCapability,
    MAX_BB1_IDENTITY_COMPONENT_BYTES, MIN_BB1_IDENTITY_COMPONENT_BYTES,
    build_bb1_bind_identity_params, build_bb1_bind_identity_payload, build_bb1_kem_capability,
    build_bb1_setup_params, build_bb1_setup_payload,
};

/// Covers: CR-08, CD-08, BRANCH-BIND-IDENTITY-PARAM-SET-OR-SCOPE-REFUSAL, BRANCH-BIND-IDENTITY-COMPONENT-BOUNDS-REFUSAL, BRANCH-BIND-IDENTITY-TARGET-POINT-IS-IDENTITY, BRANCH-BIND-IDENTITY-VALID
/// Contract: bind_identity enforces CD-08 parameter-set/target scope match and 1..=512B component bounds, propagates scalar-hash errors, rejects F_I == O when u0 == -(u1^I), and produces distinct asset vs entitlement bound identities.
/// Arrange: valid asset and entitlement BN254 parameter sets, empty and 513-byte identity slices, failing scalar hasher, and synthetic parameter set with u0 = -(u1^I).
/// Act: invoke bind_identity across scope-mismatch, out-of-bounds, hash-error, F_I == O, and valid asset/entitlement cases.
/// Assert: each refusal returns its exact Bb1KemError and valid Asset and Entitlement bindings produce non-identity F_I with domain-separated scalars.
#[test]
fn bind_identity_enforces_scope_bounds_and_rejects_identity_target_point() {
    // Arrange
    let pairing_helper = TestCyclicPairingCapability::healthy_bn254();
    let bn_cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let failing_hash_cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::new(
            HashToScalarAlgorithmId::Keccak256,
            TestHashFault::FailHashBytes,
        ),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let coin_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x21; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u0 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x22; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x23; SCALAR_CANONICAL_BYTES]),
    });
    let setup_asset = bn_cap
        .setup(
            build_bb1_setup_params(Bb1SetupParamsOverrides::default()),
            build_bb1_setup_payload(
                &coin_alpha,
                Bb1PublicGeneratorsPayload::FromSecretCoins {
                    u0_coin: &coin_u0,
                    u1_coin: &coin_u1,
                },
                Bb1SetupPayloadOverrides,
            ),
        )
        .expect("asset setup succeeds");
    let ps_material = build_boneh_boyen_bn254_parameter_set_material_view(
        BonehBoyenBn254ParameterSetMaterialViewOverrides {
            g1: Some(setup_asset.g1_evm_bytes.clone().try_into().expect("64B")),
            u0: Some(setup_asset.u0_evm_bytes.clone().try_into().expect("64B")),
            u1: Some(setup_asset.u1_evm_bytes.clone().try_into().expect("64B")),
            g2: Some(setup_asset.g2_evm_bytes.clone().try_into().expect("128B")),
            hpub: Some(setup_asset.hpub_evm_bytes.clone().try_into().expect("128B")),
            ..Default::default()
        },
    );
    let asset_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        view: Some(ParameterSetView::BonehBoyenBn254Asset(ps_material.clone())),
    });
    let ent_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
        view: Some(ParameterSetView::BonehBoyenBn254Entitlement(ps_material)),
    });
    let oversized = [0xAB_u8; MAX_BB1_IDENTITY_COMPONENT_BYTES + 1];

    // Act
    let scope_refusal = bn_cap.bind_identity(
        build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides::default()),
        build_bb1_bind_identity_payload(
            &asset_ps,
            Bb1IdentityTarget::Entitlement {
                asset_id_bytes: b"asset-1",
                entitlement_id_bytes: b"ent-1",
            },
            Bb1BindIdentityPayloadOverrides,
        ),
    );
    let empty_refusal = bn_cap.bind_identity(
        build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides::default()),
        build_bb1_bind_identity_payload(
            &asset_ps,
            Bb1IdentityTarget::Asset {
                asset_id_bytes: b"",
            },
            Bb1BindIdentityPayloadOverrides,
        ),
    );
    let max_refusal = bn_cap.bind_identity(
        build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
        }),
        build_bb1_bind_identity_payload(
            &ent_ps,
            Bb1IdentityTarget::Entitlement {
                asset_id_bytes: b"asset-1",
                entitlement_id_bytes: &oversized,
            },
            Bb1BindIdentityPayloadOverrides,
        ),
    );
    let hash_refusal = failing_hash_cap.bind_identity(
        build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides::default()),
        build_bb1_bind_identity_payload(
            &asset_ps,
            Bb1IdentityTarget::Asset {
                asset_id_bytes: b"asset-1",
            },
            Bb1BindIdentityPayloadOverrides,
        ),
    );
    let bound_asset = bn_cap
        .bind_identity(
            build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides::default()),
            build_bb1_bind_identity_payload(
                &asset_ps,
                Bb1IdentityTarget::Asset {
                    asset_id_bytes: b"asset-1",
                },
                Bb1BindIdentityPayloadOverrides,
            ),
        )
        .expect("asset identity binds");
    let bound_entitlement = bn_cap
        .bind_identity(
            build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_bind_identity_payload(
                &ent_ps,
                Bb1IdentityTarget::Entitlement {
                    asset_id_bytes: b"asset-1",
                    entitlement_id_bytes: b"ent-1",
                },
                Bb1BindIdentityPayloadOverrides,
            ),
        )
        .expect("entitlement identity binds");

    let u1_to_i = pairing_helper.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(
            &setup_asset.u1,
            &bound_asset.identity_scalar_i,
            GroupScalarMulPayloadOverrides,
        ),
    );
    let neg_u1_to_i = pairing_helper.g1_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&u1_to_i, GroupUnaryPayloadOverrides),
    );
    let degenerate_u0_bytes: [u8; BN254_G1_EVM_BYTES] = pairing_helper
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            }),
            build_group_inspect_payload(&neg_u1_to_i, GroupInspectPayloadOverrides),
        )
        .bytes
        .try_into()
        .expect("64B");
    let degenerate_ps =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
            view: Some(ParameterSetView::BonehBoyenBn254Asset(
                build_boneh_boyen_bn254_parameter_set_material_view(
                    BonehBoyenBn254ParameterSetMaterialViewOverrides {
                        g1: Some(setup_asset.g1_evm_bytes.try_into().expect("64B")),
                        u0: Some(degenerate_u0_bytes),
                        u1: Some(setup_asset.u1_evm_bytes.try_into().expect("64B")),
                        g2: Some(setup_asset.g2_evm_bytes.try_into().expect("128B")),
                        hpub: Some(setup_asset.hpub_evm_bytes.try_into().expect("128B")),
                        ..Default::default()
                    },
                ),
            )),
        });
    let identity_point_refusal = bn_cap.bind_identity(
        build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides::default()),
        build_bb1_bind_identity_payload(
            &degenerate_ps,
            Bb1IdentityTarget::Asset {
                asset_id_bytes: b"asset-1",
            },
            Bb1BindIdentityPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        scope_refusal,
        Err(Bb1KemError::IdentityTargetScopeMismatch {
            parameter_set_scope: IdentityScope::Asset,
            target_scope: IdentityScope::Entitlement,
        })
    );
    assert_eq!(
        empty_refusal,
        Err(Bb1KemError::IdentityComponentLengthOutOfBounds {
            min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES,
            max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        max_refusal,
        Err(Bb1KemError::IdentityComponentLengthOutOfBounds {
            min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES,
            max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES,
            actual_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES + 1,
        })
    );
    assert_eq!(
        hash_refusal,
        Err(Bb1KemError::ScalarHash(
            ScalarHashError::PayloadBytesExceedMax {
                max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
                actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES + 1,
            }
        ))
    );
    assert_eq!(
        identity_point_refusal,
        Err(Bb1KemError::IdentityTargetPointIsIdentity)
    );
    assert!(!pairing_helper.g1_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(&bound_asset.target_point_f_i, GroupInspectPayloadOverrides),
    ));
    assert!(!pairing_helper.g1_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(
            &bound_entitlement.target_point_f_i,
            GroupInspectPayloadOverrides,
        ),
    ));
    assert_ne!(
        bound_asset.identity_scalar_i,
        bound_entitlement.identity_scalar_i
    );
    assert_eq!(bound_asset.identity_scope, IdentityScope::Asset);
    assert_eq!(bound_entitlement.identity_scope, IdentityScope::Entitlement);
} // bind_identity_enforces_scope_bounds_and_rejects_identity_target_point
