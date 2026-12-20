//! Unit tests covering `keyed_digest`, `PlatformPathsDiscoveryInput`, `PlatformPathsInvocationEnvelope`, and `PlatformPathsPortPayload` in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperError, build_secret_wrapper,
};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpecOverrides,
    PlatformPathsInputFormsOverrides, PlatformPathsMemberDeclarationConstructorParamsOverrides,
    PrincipalPermissionScope, build_host_target_spec, build_platform_paths_input_forms,
    build_platform_paths_member_declaration,
};

use super::mock_malformed::raw_host_target_product;
use super::{
    MAX_PORT_DIGEST_CONTEXT_BYTES, PlatformPathsDiscoveryInput,
    PlatformPathsDiscoveryInputOverrides, PlatformPathsDiscoveryInputReceiptParamsOverrides,
    PlatformPathsInvocationEnvelope, PlatformPathsKeyedDigestParamsOverrides,
    PlatformPathsPortPayloadOverrides, PlatformPathsPortProductError,
    arb_platform_paths_discovery_input, build_discovered_platform_paths, build_host_target_product,
    build_platform_paths_discovery_input, build_platform_paths_discovery_input_receipt_params,
    build_platform_paths_discovery_input_view, build_platform_paths_input_fingerprint_params,
    build_platform_paths_keyed_digest_params, build_platform_paths_port_payload,
    build_store_root_directory_product,
};

const INPUT_SEED: [u8; 32] = [0x7C_u8; 32];

/// Covers: SI-03, SI-05, ST-02, BRANCH-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-KEYED-DIGEST-TRANSCRIPT-OVERFLOW-OR-WRAPPER-REFUSAL, BRANCH-KEYED-DIGEST-SUCCESS
/// Contract: keyed_digest on HostTargetProduct, StoreRootDirectoryProduct, and DiscoveredPlatformPaths refuses oversized context and invalid digest_key, and produces deterministic domain-separated KeyedDigest values on valid inputs.
/// Arrange: built HostTargetProduct, StoreRootDirectoryProduct, DiscoveredPlatformPaths, SecretWrapper, valid key/context, oversized context, and empty/oversized digest keys.
/// Act: invoke keyed_digest on all three products across invalid and valid parameter combinations.
/// Assert: oversized context returns DigestContextExceedsMaximum, invalid digest_key returns SecretWrapper error, and valid calls return deterministic distinct KeyedDigest values.
#[test]
fn keyed_digest_refuses_bounds_violations_and_separates_products()
-> Result<(), PlatformPathsPortProductError> {
    // Arrange
    let secret = build_secret_wrapper(Default::default());
    let key = b"platform-paths-port-test-digest-key";
    let ctx = b"stage-context-v1";
    let alt_ctx = b"stage-context-v2";
    let oversized_ctx = vec![0xAB_u8; MAX_PORT_DIGEST_CONTEXT_BYTES.saturating_add(1)];
    let oversized_key = vec![0xCD_u8; MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1)];
    let host = build_host_target_product(Default::default());
    let root = build_store_root_directory_product(Default::default());
    let bundle = build_discovered_platform_paths(Default::default());

    // Act
    let host_over_ctx = host.keyed_digest(build_platform_paths_keyed_digest_params(
        &secret,
        key,
        &oversized_ctx,
        PlatformPathsKeyedDigestParamsOverrides,
    ));
    let root_empty_key = root.keyed_digest(build_platform_paths_keyed_digest_params(
        &secret,
        b"",
        ctx,
        PlatformPathsKeyedDigestParamsOverrides,
    ));
    let bundle_over_key = bundle.keyed_digest(build_platform_paths_keyed_digest_params(
        &secret,
        &oversized_key,
        ctx,
        PlatformPathsKeyedDigestParamsOverrides,
    ));
    let host_d1 = host.keyed_digest(build_platform_paths_keyed_digest_params(
        &secret,
        key,
        ctx,
        PlatformPathsKeyedDigestParamsOverrides,
    ))?;
    let host_d2 = host.keyed_digest(build_platform_paths_keyed_digest_params(
        &secret,
        key,
        ctx,
        PlatformPathsKeyedDigestParamsOverrides,
    ))?;
    let host_alt = host.keyed_digest(build_platform_paths_keyed_digest_params(
        &secret,
        key,
        alt_ctx,
        PlatformPathsKeyedDigestParamsOverrides,
    ))?;
    let root_d = root.keyed_digest(build_platform_paths_keyed_digest_params(
        &secret,
        key,
        ctx,
        PlatformPathsKeyedDigestParamsOverrides,
    ))?;
    let bundle_d = bundle.keyed_digest(build_platform_paths_keyed_digest_params(
        &secret,
        key,
        ctx,
        PlatformPathsKeyedDigestParamsOverrides,
    ))?;

    // Assert
    assert_eq!(
        host_over_ctx,
        Err(PlatformPathsPortProductError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PORT_DIGEST_CONTEXT_BYTES.saturating_add(1),
            max_bytes: MAX_PORT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        root_empty_key,
        Err(PlatformPathsPortProductError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        bundle_over_key,
        Err(PlatformPathsPortProductError::SecretWrapper(
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1),
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(host_d1, host_d2);
    assert_ne!(host_d1, host_alt);
    assert_ne!(host_d1, root_d);
    assert_ne!(root_d, bundle_d);
    assert_ne!(host_d1, bundle_d);
    Ok(())
} // keyed_digest_refuses_bounds_violations_and_separates_products

/// Covers: SI-03, SI-05, ST-02, BRANCH-DISCOVERY-INPUT-FORMS-AND-EMPTY-SINGLE-USE-CUSTODY, BRANCH-DISCOVERY-INPUT-DECODE-PRINCIPAL-SLOT-MISMATCH, BRANCH-DISCOVERY-INPUT-DECODE-HOST-TARGET-OR-INNER-REFUSAL, BRANCH-DISCOVERY-INPUT-DECODE-VALID, BRANCH-DISCOVERY-INPUT-FINGERPRINT-REFUSAL, BRANCH-DISCOVERY-INPUT-FINGERPRINT-SUCCESS, BRANCH-PAYLOAD-EXECUTION-SCOPE-ADMITTED, BRANCH-PAYLOAD-EXECUTION-SCOPE-REFUSED
/// Contract: PlatformPathsDiscoveryInput, PlatformPathsInvocationEnvelope, and PlatformPathsPortPayload project forms and empty single-use custody, enforce principal-before-host receipt decoding, compute deterministic composite input fingerprints, and admit/refuse execution scopes against PlatformPathsMemberDeclaration.
/// Arrange: valid and malformed discovery inputs, an envelope, a payload, a member declaration admitting StageExecution only, and a SecretWrapper.
/// Act: exercise input_forms, single_use_forms, empty_single_use_recovery, input/into_input, decode_receipt, compute_input_fingerprint, validate_execution_scope, and seeded arb_platform_paths_discovery_input.
/// Assert: every valid path returns exact expected forms, views, deterministic fingerprints, and admitted scopes; every refusal path returns its exact error variant.
#[test]
fn discovery_input_envelope_payload_receipt_fingerprint_and_scope_checks()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let input = build_platform_paths_discovery_input(Default::default());
    let expected_view = build_platform_paths_discovery_input_view(Default::default());
    let expected_forms = input.input_forms();
    let envelope = PlatformPathsInvocationEnvelope::Fresh(input.clone());
    let payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
        envelope: Some(envelope.clone()),
        ..Default::default()
    });
    let declaration = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            admitted_execution_scopes: Some(BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
            ])),
            ..Default::default()
        },
    );
    let refused_payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
        execution_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                ..Default::default()
            },
        )),
        envelope: Some(envelope.clone()),
    });
    let malformed_host_input =
        build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
            holder_principal: Some(input.holder_principal.clone()),
            host_target: Some(raw_host_target_product(
                expected_forms.host_target,
                Vec::new(),
            )),
        });
    let wrong_host_form = HostTargetFormDescriptor::WindowsAbsolute(build_host_target_spec(
        HostTargetSpecOverrides {
            architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        },
    ));
    let secret = build_secret_wrapper(Default::default());
    let key = b"input-fingerprint-key";
    let ctx = b"discovery-ctx";
    let oversized_ctx = vec![0x11_u8; MAX_PORT_DIGEST_CONTEXT_BYTES.saturating_add(1)];

    // Act
    let decoded = input.decode_receipt(build_platform_paths_discovery_input_receipt_params(
        PlatformPathsDiscoveryInputReceiptParamsOverrides {
            accepted_forms: Some(expected_forms),
        },
    ))?;
    let principal_mismatch =
        input.decode_receipt(build_platform_paths_discovery_input_receipt_params(
            PlatformPathsDiscoveryInputReceiptParamsOverrides {
                accepted_forms: Some(build_platform_paths_input_forms(
                    PlatformPathsInputFormsOverrides {
                        holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        host_target: Some(expected_forms.host_target),
                    },
                )),
            },
        ));
    let host_mismatch = input.decode_receipt(build_platform_paths_discovery_input_receipt_params(
        PlatformPathsDiscoveryInputReceiptParamsOverrides {
            accepted_forms: Some(build_platform_paths_input_forms(
                PlatformPathsInputFormsOverrides {
                    holder_principal: Some(expected_forms.holder_principal),
                    host_target: Some(wrong_host_form),
                },
            )),
        },
    ));
    let inner_host_err =
        malformed_host_input.decode_receipt(build_platform_paths_discovery_input_receipt_params(
            PlatformPathsDiscoveryInputReceiptParamsOverrides {
                accepted_forms: Some(expected_forms),
            },
        ));
    let fp1 = input.compute_input_fingerprint(build_platform_paths_input_fingerprint_params(
        &secret,
        key,
        ctx,
        Default::default(),
    ))?;
    let fp2 = input.compute_input_fingerprint(build_platform_paths_input_fingerprint_params(
        &secret,
        key,
        ctx,
        Default::default(),
    ))?;
    let fp_alt = input.compute_input_fingerprint(build_platform_paths_input_fingerprint_params(
        &secret,
        key,
        b"other-ctx",
        Default::default(),
    ))?;
    let fp_over_ctx =
        input.compute_input_fingerprint(build_platform_paths_input_fingerprint_params(
            &secret,
            key,
            &oversized_ctx,
            Default::default(),
        ));
    let fp_empty_key = input.compute_input_fingerprint(
        build_platform_paths_input_fingerprint_params(&secret, b"", ctx, Default::default()),
    );
    let admitted_scope = payload.validate_execution_scope(&declaration);
    let refused_scope = refused_payload.validate_execution_scope(&declaration);

    // Assert
    assert_eq!(envelope.input(), &input);
    assert_eq!(payload.input(), &input);
    assert_eq!(payload.input_forms(), expected_forms);
    assert_eq!(
        payload.execution_scope_kind(),
        ExecutionIdempotencyScopeKind::StageExecution
    );
    assert_eq!(envelope.into_input(), input);
    assert!(input.single_use_forms().is_empty());
    assert!(PlatformPathsDiscoveryInput::empty_single_use_recovery().is_empty());
    assert_eq!(decoded, expected_view);
    assert_eq!(
        principal_mismatch,
        Err(
            PlatformPathsPortProductError::HolderPrincipalSlotFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            }
        )
    );
    assert_eq!(
        host_mismatch,
        Err(PlatformPathsPortProductError::HostTargetFormMismatch {
            expected_form: wrong_host_form,
            actual_form: expected_forms.host_target,
        })
    );
    assert_eq!(
        inner_host_err,
        Err(PlatformPathsPortProductError::EmptyProductEncoding)
    );
    assert_eq!(fp1, fp2);
    assert_ne!(fp1, fp_alt);
    assert_eq!(
        fp_over_ctx,
        Err(PlatformPathsPortProductError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PORT_DIGEST_CONTEXT_BYTES.saturating_add(1),
            max_bytes: MAX_PORT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        fp_empty_key,
        Err(PlatformPathsPortProductError::DeploymentIdentity(
            DeploymentIdentityError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
        ))
    );
    assert_eq!(
        admitted_scope,
        Ok(ExecutionIdempotencyScopeKind::StageExecution)
    );
    assert_eq!(
        refused_scope,
        Err(PlatformPathsPortProductError::UnadmittedExecutionScope {
            scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
        })
    );

    let config = Config {
        cases: 16,
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &INPUT_SEED),
    );
    runner
        .run(&arb_platform_paths_discovery_input(), |gen_input| {
            let forms = gen_input.input_forms();
            let _view = gen_input
                .decode_receipt(build_platform_paths_discovery_input_receipt_params(
                    PlatformPathsDiscoveryInputReceiptParamsOverrides {
                        accepted_forms: Some(forms),
                    },
                ))
                .map_err(|err| proptest::test_runner::TestCaseError::fail(err.to_string()))?;
            Ok(())
        })
        .map_err(|err| format!("discovery input proptest failed: {err}"))?;
    Ok(())
} // discovery_input_envelope_payload_receipt_fingerprint_and_scope_checks
