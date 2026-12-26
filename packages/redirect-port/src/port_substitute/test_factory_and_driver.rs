//! Unit tests for [`RedirectPortSubstituteSubjectFactory`] and [`RedirectPortSubstituteContractDriver`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteSetupError;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{RedirectPresentRootForm, RedirectScope, RedirectScopedBindingForm};
use crate::error::{
    RedirectError, RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams,
};

use super::*;

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-FACTORY-TRY-NEW-REFUSED, BRANCH-FACTORY-TRY-NEW-AND-PREPARE-SUBJECT, BRANCH-CONTRACT-DRIVER-CLOCK-AND-DRIFT
/// Contract: RedirectPortSubstituteSubjectFactory::try_new validates timestamp, digest key, and inner store wrapping key; prepare_port_contract_subject refuses zero timestamp or invalid initial host configs and otherwise wires paired substitute + store + driver; driver advances clock and injects drift while mapping control errors cleanly.
/// Arrange: invalid factory params (zero timestamp, wrong digest key, all-zero digest key, all-zero store wrapping key) and a valid factory.
/// Act: invoke try_new across invalid/valid params, prepare_port_contract_subject with zero timestamp, invalid host config, and valid host config, then invoke driver clock advance and drift injection.
/// Assert: invalid inputs yield exact SetupError / RedirectError dispositions and downcast control errors; valid subject driver advances clock and returns drifted MerkleRootProduct.
#[test]
fn subject_factory_and_contract_driver_enforce_validation_and_delegate_control() {
    // Arrange
    let zero_ts = build_redirect_port_substitute_subject_factory_constructor_params(
        RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides {
            default_initial_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let wrong_digest_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let bad_digest_params = build_redirect_port_substitute_subject_factory_constructor_params(
        RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides {
            digest_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_digest_form),
                    secret_bytes: Some(vec![0x22_u8; 32]),
                },
            )),
            ..Default::default()
        },
    );
    let zero_digest_params = build_redirect_port_substitute_subject_factory_constructor_params(
        RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides {
            digest_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(vec![0_u8; 32]),
                },
            )),
            ..Default::default()
        },
    );
    let zero_wrap_params = build_redirect_port_substitute_subject_factory_constructor_params(
        RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides {
            store_wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(vec![0_u8; 32]),
                },
            )),
            ..Default::default()
        },
    );
    let valid_factory_params = build_redirect_port_substitute_subject_factory_constructor_params(
        RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides {
            default_initial_unix_millis: Some(1_700_000_001_000),
            ..Default::default()
        },
    );

    // Act
    let zero_ts_err = RedirectPortSubstituteSubjectFactory::try_new(zero_ts)
        .expect_err("zero default timestamp must fail");
    let bad_digest_err = RedirectPortSubstituteSubjectFactory::try_new(bad_digest_params)
        .expect_err("invalid digest key form must fail");
    let zero_digest_err = RedirectPortSubstituteSubjectFactory::try_new(zero_digest_params)
        .expect_err("all-zero digest key must fail");
    let zero_wrap_err = RedirectPortSubstituteSubjectFactory::try_new(zero_wrap_params)
        .expect_err("all-zero store wrapping key must fail");
    let factory = RedirectPortSubstituteSubjectFactory::try_new(valid_factory_params)
        .expect("valid factory should succeed");
    let zero_prep = factory
        .prepare_port_contract_subject(
            PrepareRedirectPortContractSubjectParams {
                initial_unix_millis: 0,
            },
            PrepareRedirectPortContractSubjectPayload {
                initial_host_configs: Vec::new(),
            },
        )
        .expect_err("zero initial_unix_millis must fail");
    let bad_seed_prep = factory
        .prepare_port_contract_subject(
            PrepareRedirectPortContractSubjectParams {
                initial_unix_millis: 1_700_000_001_000,
            },
            PrepareRedirectPortContractSubjectPayload {
                initial_host_configs: vec![build_redirect_initial_host_config(
                    RedirectInitialHostConfigOverrides {
                        scope: Some(RedirectScope::Project),
                        scoped_binding_form: Some(RedirectScopedBindingForm::User),
                        ..Default::default()
                    },
                )],
            },
        )
        .expect_err("mismatched initial host config must fail");
    let prepared = factory
        .prepare_port_contract_subject(
            PrepareRedirectPortContractSubjectParams {
                initial_unix_millis: 1_700_000_001_000,
            },
            PrepareRedirectPortContractSubjectPayload {
                initial_host_configs: vec![build_redirect_initial_host_config(Default::default())],
            },
        )
        .expect("valid subject preparation must succeed");
    let next_ts = prepared
        .driver
        .advance_subject_clock(
            build_advance_redirect_contract_clock_params(
                AdvanceRedirectContractClockParamsOverrides {
                    delta_millis: Some(1_000),
                },
            ),
            build_advance_redirect_contract_clock_payload(Default::default()),
        )
        .expect("clock advance must succeed");
    let overflow_err = prepared
        .driver
        .advance_subject_clock(
            AdvanceRedirectContractClockParams {
                delta_millis: u64::MAX,
            },
            AdvanceRedirectContractClockPayload,
        )
        .expect_err("clock overflow must map to PreEffectFailure");
    let drifted_product = prepared
        .driver
        .inject_host_config_drift(
            build_inject_redirect_host_drift_params(Default::default()),
            build_inject_redirect_host_drift_payload(Default::default()),
        )
        .expect("valid drift injection must succeed");
    let bad_drift_err = prepared
        .driver
        .inject_host_config_drift(
            InjectRedirectHostDriftParams {
                scope: RedirectScope::Workspace,
                scoped_binding_form: RedirectScopedBindingForm::User,
                drifted_root_form: RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                drift_seed: [0x12_u8; 32],
            },
            build_inject_redirect_host_drift_payload(Default::default()),
        )
        .expect_err("invalid drift injection must map to ValueRefusal");

    // Assert
    assert_eq!(
        zero_ts_err,
        RedirectSubstituteSetupError::ZeroInitialTimestamp
    );
    assert_eq!(
        bad_digest_err,
        RedirectSubstituteSetupError::InvalidDigestKeyForm {
            actual_form: wrong_digest_form,
        }
    );
    assert_eq!(
        zero_digest_err,
        RedirectSubstituteSetupError::AllZeroDigestKeyMaterial
    );
    assert_eq!(
        zero_wrap_err,
        RedirectSubstituteSetupError::StoreSetup(
            IdempotencyStoreSubstituteSetupError::AllZeroWrappingKeyMaterial
        )
    );
    assert_eq!(factory.default_initial_unix_millis(), 1_700_000_001_000);
    assert_eq!(
        factory.default_initial_nonzero_unix_millis().get(),
        1_700_000_001_000
    );
    assert_eq!(
        factory.store_declaration().identifier(),
        IdempotencyStoreIdentifier::Redb
    );
    assert_eq!(
        factory.store_plan_params().namespace().as_str(),
        "stage.redirect.npm"
    );
    assert_eq!(
        factory.declaration().identifier(),
        crate::declaration::RedirectIdentifier::Npm
    );
    assert_eq!(
        *zero_prep,
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            member_source: Box::new(RedirectSubstituteSetupError::ZeroInitialTimestamp),
            unconsumed_single_use: None,
        })
    );
    assert_eq!(
        zero_prep.downcast_member_source::<RedirectSubstituteSetupError>(),
        Some(&RedirectSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        *bad_seed_prep,
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            member_source: Box::new(RedirectSubstituteControlError::TargetScopeMismatch {
                target_scope: RedirectScope::Project,
                binding_scope: RedirectScope::User,
            }),
            unconsumed_single_use: None,
        })
    );
    assert_eq!(
        bad_seed_prep.downcast_member_source::<RedirectSubstituteControlError>(),
        Some(&RedirectSubstituteControlError::TargetScopeMismatch {
            target_scope: RedirectScope::Project,
            binding_scope: RedirectScope::User,
        })
    );
    assert_eq!(next_ts, 1_700_000_002_000);
    assert_eq!(
        *overflow_err,
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(RedirectSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: 1_700_000_002_000,
                delta_millis: u64::MAX,
            }),
            unconsumed_single_use: None,
        })
    );
    assert_eq!(
        overflow_err.downcast_member_source::<RedirectSubstituteControlError>(),
        Some(&RedirectSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: 1_700_000_002_000,
            delta_millis: u64::MAX,
        })
    );
    assert_eq!(
        drifted_product.form(),
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
            codec_kind: MerkleCodecKind::FieldFrame,
        }
        .into_merkle_root_form()
    );
    assert_eq!(
        *bad_drift_err,
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            member_source: Box::new(RedirectSubstituteControlError::TargetScopeMismatch {
                target_scope: RedirectScope::Workspace,
                binding_scope: RedirectScope::User,
            }),
            unconsumed_single_use: None,
        })
    );
    assert_eq!(
        bad_drift_err.downcast_member_source::<RedirectSubstituteControlError>(),
        Some(&RedirectSubstituteControlError::TargetScopeMismatch {
            target_scope: RedirectScope::Workspace,
            binding_scope: RedirectScope::User,
        })
    );
} // subject_factory_and_contract_driver_enforce_validation_and_delegate_control
