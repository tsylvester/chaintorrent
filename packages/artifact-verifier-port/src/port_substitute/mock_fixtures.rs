//! Private `test-support` fixture construction helpers shared by [`super::mock_contract`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprintConstructorParamsOverrides,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigestOverrides, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_keyed_digest, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    SignatureSchemeId, build_handshake_key_commitment, build_handshake_key_commitment_view,
};

use crate::call::{
    ArtifactVerifierCallDeps, ArtifactVerifierCallDepsConstructorParams,
    RegisteredArtifactVerifierMember, RegisteredArtifactVerifierMemberParams,
};
use crate::declaration::{
    ArtifactTargetOs, ArtifactVerifierDeclaration, ArtifactVerifierExecutionContext,
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInput, ArtifactVerifierInputOverrides, ArtifactVerifierPlanParams,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, CanonicalMemberDeclarationParams,
    SignedArtifactBundle, SignedArtifactBundleConstructorParams,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleReceiptParams,
    SignerKeyTrustRuleConstructorParamsOverrides, SignerKeyTrustRuleSpec,
    SingleUseTicketRequirement, TrustedSignerKeyIdConstructorParamsOverrides,
    arb_malformed_signed_artifact_bundle, build_artifact_verifier_execution_context,
    build_artifact_verifier_input, build_artifact_verifier_plan_params,
    build_signer_key_trust_rule, build_trusted_signer_key_id,
};
use crate::port::IArtifactVerifierPort;

use super::interface::{
    ArtifactVerifierSubstituteServiceMode, InMemoryArtifactVerifierPortSubstitute,
};
use super::mock::{
    ArtifactVerifierSubstituteConstructorParamsOverrides, DEFAULT_MINT_SIGNER_COMMITMENT_BYTE,
    MintSignedArtifactParamsOverrides, build_in_memory_artifact_verifier_port_substitute,
    build_mint_signed_artifact_params,
};

pub(super) const HISTORICAL_SIGNER_BYTE: u8 = 0x66;
pub(super) const REVOKED_SIGNER_BYTE: u8 = 0x77;
const HISTORICAL_VALID_FROM_MILLIS: u64 = 1_699_000_000_000;
const HISTORICAL_RETIRED_AT_MILLIS: u64 = 1_700_000_005_000;
pub(super) const HISTORICAL_SIGNED_AT_MILLIS: u64 = 1_700_000_002_000;
const TICKET_SECRET_BYTE_LENGTH: usize = 16;

pub(super) fn build_verification_ticket(fill_byte: u8) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: TICKET_SECRET_BYTE_LENGTH,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![fill_byte; TICKET_SECRET_BYTE_LENGTH]),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn build_distinct_execution_context(
    key_byte: u8,
    fingerprint_byte: u8,
) -> ArtifactVerifierExecutionContext {
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([key_byte; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([key_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        });
    let input_fingerprint = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([fingerprint_byte; 64]),
        })),
    });
    build_artifact_verifier_execution_context(
        ArtifactVerifierExecutionContextConstructorParamsOverrides {
            idempotency_key: Some(idempotency_key),
            input_fingerprint: Some(input_fingerprint),
        },
    )
}

pub(super) fn build_verifier_call_deps_for_mode(
    service_mode: ArtifactVerifierSubstituteServiceMode,
) -> ArtifactVerifierCallDeps {
    let mut members = BTreeMap::new();
    for identifier in ArtifactVerifierIdentifier::ALL {
        let declaration =
            ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams {
                identifier,
            });
        let substitute = build_in_memory_artifact_verifier_port_substitute(
            ArtifactVerifierSubstituteConstructorParamsOverrides {
                declaration: Some(declaration.clone()),
                initial_service_mode: Some(service_mode),
                ..Default::default()
            },
        );
        let port: Arc<dyn IArtifactVerifierPort> = Arc::new(substitute);
        members.insert(
            identifier,
            RegisteredArtifactVerifierMember::new(RegisteredArtifactVerifierMemberParams {
                declaration,
                port,
            }),
        );
    }
    ArtifactVerifierCallDeps::try_new(ArtifactVerifierCallDepsConstructorParams { members })
        .expect("all closed ArtifactVerifierIdentifier declarations register coherently")
}

pub(super) fn build_plan_for_verifier(
    verifier: ArtifactVerifierIdentifier,
    ticket_policy: SingleUseTicketRequirement,
    max_artifact_bytes: Option<u64>,
) -> ArtifactVerifierPlanParams {
    let target_os = match verifier {
        ArtifactVerifierIdentifier::Sigstore => ArtifactTargetOs::Linux,
        ArtifactVerifierIdentifier::Authenticode => ArtifactTargetOs::Windows,
        ArtifactVerifierIdentifier::AppleNotarization => ArtifactTargetOs::Macos,
    };
    let active_id = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        key_commitment: Some([DEFAULT_MINT_SIGNER_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    });
    let active_rule = build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
        spec: Some(SignerKeyTrustRuleSpec::Active {
            valid_from_unix_millis: 1_700_000_000_000,
        }),
    });
    let historical_id = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        key_commitment: Some([HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
    });
    let historical_rule =
        build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
            spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                valid_from_unix_millis: HISTORICAL_VALID_FROM_MILLIS,
                retired_at_unix_millis: HISTORICAL_RETIRED_AT_MILLIS,
            }),
        });
    let revoked_id = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        key_commitment: Some([REVOKED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
    });
    let revoked_rule = build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
        spec: Some(SignerKeyTrustRuleSpec::Revoked {
            revoked_at_unix_millis: 1_700_000_001_000,
        }),
    });
    build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
        target_os: Some(target_os),
        single_use_ticket_policy: Some(ticket_policy),
        trusted_signers: Some(BTreeMap::from([
            (active_id, active_rule),
            (historical_id, historical_rule),
            (revoked_id, revoked_rule),
        ])),
        max_artifact_bytes,
        ..Default::default()
    })
}

pub(super) fn build_minted_input(
    substitute: &InMemoryArtifactVerifierPortSubstitute,
    mint_overrides: MintSignedArtifactParamsOverrides,
    ticket: Option<SingleUseWrapper>,
) -> ArtifactVerifierInput {
    let mint_params = build_mint_signed_artifact_params(mint_overrides);
    let suite_digest = mint_params.compatibility_suite_digest;
    let signer_scheme = mint_params.signer_scheme;
    let signer_key = mint_params.signer_key_commitment;
    let minted = substitute
        .mint_signed_artifact(mint_params)
        .expect("mint_signed_artifact succeeds for valid port-contract builder fixture");
    build_artifact_verifier_input(ArtifactVerifierInputOverrides {
        signed_bundle: Some(minted.signed_bundle),
        provenance_bundle: Some(minted.provenance_bundle),
        compatibility_suite: Some(build_compatibility_suite_id(
            CompatibilitySuiteIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_compatibility_suite_id_view(
                    CompatibilitySuiteIdViewOverrides {
                        bytes: Some(suite_digest),
                    },
                )),
            },
        )),
        signer_key_commitment: Some(build_handshake_key_commitment(
            HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_handshake_key_commitment_view(
                    HandshakeKeyCommitmentViewOverrides {
                        scheme_id: Some(signer_scheme),
                        commitment: Some(signer_key),
                    },
                )),
            },
        )),
        rotation_anchor: Some(None),
        single_use_ticket: Some(ticket),
    })
}

pub(super) fn tamper_signed_bundle_signature(
    bundle: &SignedArtifactBundle,
) -> SignedArtifactBundle {
    let form_descriptor = bundle.form_descriptor();
    let mut view = bundle
        .decode_receipt(SignedArtifactBundleReceiptParams {
            accepted_form: form_descriptor,
        })
        .expect("minted signed bundle decodes cleanly before tampering");
    view.signature_bundle_bytes[0] ^= 0xFF;
    SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
        form_descriptor,
        view,
    })
    .expect("bit-flipped signature payload re-encodes as syntactically valid bundle")
}

pub(super) fn sample_malformed_bundle(
    form_descriptor: SignedArtifactBundleFormDescriptor,
) -> SignedArtifactBundle {
    let mut runner = TestRunner::deterministic();
    arb_malformed_signed_artifact_bundle(form_descriptor)
        .new_tree(&mut runner)
        .expect("deterministic malformed bundle generation succeeds")
        .current()
}
