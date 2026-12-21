//! Unit tests proving `Send + Sync + 'static` bounds, `WalletPortParams` deterministic ordering, non-irreversible `WalletInvocationEnvelope` posture, secret-safe `Debug` formatting on `WalletPortPayload`, and `mock.rs` builder fidelity in [`super`] (`IW-07`, `BS32`).

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, build_keyed_digest, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    WalletCustodyIsolationPosture, WalletEffectPosture,
    WalletExecutionContextConstructorParamsOverrides, WalletInputOverrides, WalletOperationKind,
    WalletPqAnchorRequirement, WalletSessionFormDescriptor, WalletSigningProtocol,
    WalletStagePlanParamsConstructorParamsOverrides, build_wallet_execution_context,
    build_wallet_input, build_wallet_stage_plan_params,
};

use super::{
    IWalletPort, WalletInvocationEnvelope, WalletPortCallFuture, WalletPortCallReturn,
    WalletPortParams, WalletPortParamsOverrides, WalletPortPayload, WalletPortPayloadOverrides,
    build_wallet_port_params, build_wallet_port_payload,
};

fn assert_send<T: Send>() {}
fn assert_send_sync<T: Send + Sync + ?Sized>() {}
fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-07, BS32
/// Contract: every owned port parameter, envelope, payload, direct return, and override type satisfies Send + Sync + 'static, dyn IWalletPort is Send + Sync, WalletPortCallFuture is Send, WalletPortParams orders deterministically in BTreeSet/BTreeMap across Base and Chain_PQ plans, Fresh WalletInput passes validate_signing_only_isolation, and Debug on WalletInvocationEnvelope and WalletPortPayload redacts raw secret and presence-nonce bytes.
/// Arrange: Base InspectActiveSession, Base SignExplicitNonceIntent, and Chain_PQ SignExplicitNonceIntent WalletPortParams values, plus a WalletPortPayload carrying distinctive ASCII marker bytes in its VerificationSecret session_auth_token and PresenceConfirmationNonce presence_ticket.
/// Act: evaluate compile-time thread-safety assertions, insert the three WalletPortParams values into BTreeSet and BTreeMap, format WalletInvocationEnvelope and WalletPortPayload via Debug, and match WalletInvocationEnvelope exhaustively to evaluate validate_signing_only_isolation alongside WalletEffectPosture::SigningOnlyNonIrreversible.
/// Assert: BTreeSet and BTreeMap preserve strict deterministic Ord ordering across Base and Chain_PQ plans, WalletEffectPosture::SigningOnlyNonIrreversible reports performs_irreversible_effect() == false with Fresh as the sole WalletInvocationEnvelope variant, validate_signing_only_isolation returns Ok(SigningOnlyZeroCustodySecrets), and neither ASCII secret/nonce markers nor their decimal byte arrays appear in payload or envelope Debug output.
#[test]
fn wallet_port_types_satisfy_send_sync_static_ordering_and_secret_safe_debug() {
    // Arrange
    assert_send_sync::<dyn IWalletPort>();
    assert_send::<WalletPortCallFuture<'_>>();
    assert_send_sync_static::<WalletPortParams>();
    assert_send_sync_static::<WalletInvocationEnvelope>();
    assert_send_sync_static::<WalletPortPayload>();
    assert_send_sync_static::<WalletPortCallReturn>();
    assert_send_sync_static::<WalletPortParamsOverrides>();
    assert_send_sync_static::<WalletPortPayloadOverrides>();

    let base_inspect = build_wallet_port_params(WalletPortParamsOverrides {
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let base_sign = build_wallet_port_params(WalletPortParamsOverrides::default());
    let chain_pq_sign = build_wallet_port_params(WalletPortParamsOverrides {
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                target_chain_id: Some(build_caip2_chain_id(
                    Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::ChainPq),
                        chain_id: Some(512_001),
                    },
                )),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
    });

    let auth_marker = b"WALLET-PORT-AUTH-SECRET-REDACTED";
    let nonce_marker = b"WALLET-NONCE-16!";
    let auth_token = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: auth_marker.len(),
        }),
        secret_bytes: Some(auth_marker.to_vec()),
    });
    let presence_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: nonce_marker.len(),
            }),
            material: Some(SingleUseMaterial::Public(nonce_marker.to_vec())),
        });
    let payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: None,
        envelope: Some(WalletInvocationEnvelope::Fresh(build_wallet_input(
            WalletInputOverrides {
                presence_ticket: Some(Some(presence_ticket)),
                session_auth_token: Some(Some(auth_token)),
                ..WalletInputOverrides::default()
            },
        ))),
    });

    // Act
    let ordered_set: Vec<WalletPortParams> = BTreeSet::from([
        chain_pq_sign.clone(),
        base_sign.clone(),
        base_inspect.clone(),
    ])
    .into_iter()
    .collect();
    let ordered_map: BTreeMap<WalletPortParams, &str> = BTreeMap::from([
        (chain_pq_sign.clone(), "chain_pq_sign"),
        (base_sign.clone(), "base_sign"),
        (base_inspect.clone(), "base_inspect"),
    ]);
    let map_labels: Vec<&str> = ordered_map.values().copied().collect();
    let payload_debug = format!("{payload:?}");
    let envelope_debug = format!("{:?}", payload.envelope);
    let auth_decimal = format!("{auth_marker:?}");
    let nonce_decimal = format!("{nonce_marker:?}");
    let WalletInvocationEnvelope::Fresh(input) = payload.envelope;
    let isolation_result = input.validate_signing_only_isolation();

    // Assert
    assert_eq!(ordered_set, vec![base_inspect, base_sign, chain_pq_sign]);
    assert_eq!(
        map_labels,
        vec!["base_inspect", "base_sign", "chain_pq_sign"]
    );
    assert!(!WalletEffectPosture::SigningOnlyNonIrreversible.performs_irreversible_effect());
    assert_eq!(
        isolation_result,
        Ok(WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets)
    );
    assert!(!payload_debug.contains("WALLET-PORT-AUTH-SECRET-REDACTED"));
    assert!(!payload_debug.contains(&auth_decimal));
    assert!(!payload_debug.contains("WALLET-NONCE-16!"));
    assert!(!payload_debug.contains(&nonce_decimal));
    assert!(!envelope_debug.contains("WALLET-PORT-AUTH-SECRET-REDACTED"));
    assert!(!envelope_debug.contains(&auth_decimal));
    assert!(!envelope_debug.contains("WALLET-NONCE-16!"));
    assert!(!envelope_debug.contains(&nonce_decimal));
} // wallet_port_types_satisfy_send_sync_static_ordering_and_secret_safe_debug

/// Covers: IW-07, BS32
/// Contract: build_wallet_port_params and build_wallet_port_payload produce deterministic valid defaults aligned with crate::declaration builders and apply single-field and full-struct overrides verbatim while test-support PartialEq distinguishes differing contexts and envelopes.
/// Arrange: default Overrides, a Chain_PQ RotatePqKeyCommitment WalletStagePlanParams override, a custom InputFingerprint WalletExecutionContext override, and an InspectActiveSession WalletInvocationEnvelope::Fresh override.
/// Act: invoke build_wallet_port_params and build_wallet_port_payload across default and overridden combinations and compare with direct struct literals.
/// Assert: default outputs equal direct struct literals built from crate::declaration defaults, overridden params carry ChainPqCtSignIntent/WalletConnectChainPqSignIntent/MlDsa87/RotationGuardedMlDsa87, and overridden payloads replace only the specified fields while comparing unequal to defaults.
#[test]
fn port_builders_produce_valid_defaults_and_apply_field_overrides_verbatim() {
    // Arrange
    let expected_default_params = WalletPortParams {
        plan_params: build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides::default(),
        ),
    };
    let pq_plan = build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
        target_chain_id: Some(build_caip2_chain_id(
            Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::ChainPq),
                chain_id: Some(512_001),
            },
        )),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::RotatePqKeyCommitment])),
        ..WalletStagePlanParamsConstructorParamsOverrides::default()
    });
    let custom_context =
        build_wallet_execution_context(WalletExecutionContextConstructorParamsOverrides {
            idempotency_key: None,
            input_fingerprint: Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some([0x99_u8; KEYED_DIGEST_BYTE_LENGTH]),
                    })),
                },
            )),
        });
    let expected_default_payload = WalletPortPayload {
        execution_context: build_wallet_execution_context(
            WalletExecutionContextConstructorParamsOverrides::default(),
        ),
        envelope: WalletInvocationEnvelope::Fresh(build_wallet_input(
            WalletInputOverrides::default(),
        )),
    };

    // Act
    let default_params = build_wallet_port_params(WalletPortParamsOverrides::default());
    let pq_params = build_wallet_port_params(WalletPortParamsOverrides {
        plan_params: Some(pq_plan.clone()),
    });
    let default_payload = build_wallet_port_payload(WalletPortPayloadOverrides::default());
    let context_overridden_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: Some(custom_context),
        envelope: None,
    });
    let envelope_overridden_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: None,
        envelope: Some(WalletInvocationEnvelope::Fresh(build_wallet_input(
            WalletInputOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                ..WalletInputOverrides::default()
            },
        ))),
    });
    let full_overridden_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: Some(custom_context),
        envelope: Some(WalletInvocationEnvelope::Fresh(build_wallet_input(
            WalletInputOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                ..WalletInputOverrides::default()
            },
        ))),
    });

    // Assert
    assert_eq!(default_params, expected_default_params);
    assert_eq!(pq_params.plan_params, pq_plan);
    assert_eq!(
        pq_params.plan_params.expected_signing_protocol(),
        WalletSigningProtocol::ChainPqCtSignIntent
    );
    assert_eq!(
        pq_params.plan_params.expected_session_form(),
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent
    );
    assert_eq!(
        pq_params.plan_params.allowed_signing_schemes(),
        &BTreeSet::from([SignatureSchemeId::MlDsa87])
    );
    assert_eq!(
        pq_params.plan_params.pq_anchor_requirement(),
        WalletPqAnchorRequirement::RotationGuardedMlDsa87
    );

    assert_eq!(default_payload, expected_default_payload);
    assert_ne!(context_overridden_payload, default_payload);
    assert_eq!(context_overridden_payload.execution_context, custom_context);
    assert_eq!(
        context_overridden_payload.envelope,
        default_payload.envelope
    );

    assert_ne!(envelope_overridden_payload, default_payload);
    assert_eq!(
        envelope_overridden_payload.execution_context,
        default_payload.execution_context
    );
    let WalletInvocationEnvelope::Fresh(inspect_input) = envelope_overridden_payload.envelope;
    assert_eq!(
        inspect_input.operation,
        WalletOperationKind::InspectActiveSession
    );
    assert!(inspect_input.signing_request.is_none());

    assert_ne!(full_overridden_payload, default_payload);
    assert_eq!(full_overridden_payload.execution_context, custom_context);
    let WalletInvocationEnvelope::Fresh(full_input) = full_overridden_payload.envelope;
    assert_eq!(
        full_input.operation,
        WalletOperationKind::InspectActiveSession
    );
} // port_builders_produce_valid_defaults_and_apply_field_overrides_verbatim
