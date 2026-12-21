//! Unit tests covering `PackageHostOutput` metadata and fingerprinting.

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor,
    ClientEvidenceAliasProductConstructorParamsOverrides, LoopbackRegistryFormDescriptor,
    LoopbackRegistryProductConstructorParamsOverrides, PackageHostAuthorityScope,
    PackageHostDeclarationError, PackageHostOperationKind, PackageHostOutputSlot,
    PackageNamespaceIdentifier, PortablePackumentProductConstructorParamsOverrides,
    ProductFingerprintParams, build_client_evidence_alias_product, build_loopback_registry_product,
    build_portable_packument_product,
};
use crate::error::{
    PackageHostError, PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
};

use super::interface::PackageHostOutput;
use super::mock::{
    PackageHostPortFingerprintParamsOverrides, build_package_host_port_fingerprint_params,
};

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-OUTPUT-METADATA-AND-NAMESPACE
/// Contract: PackageHostOutput maps each variant to its exact operation_kind, output_slot, and namespace.
/// Arrange: default LoopbackRequestServed, ClientEvidenceAliasResolved, and PortablePackumentSynthesized outputs.
/// Act: inspect operation_kind(), output_slot(), and namespace() on all three outputs.
/// Assert: every variant returns its exact PackageHostOperationKind, PackageHostOutputSlot, and PackageNamespaceIdentifier::Npm.
#[test]
fn output_metadata_and_namespace_match_each_variant() {
    // Arrange
    let loopback = PackageHostOutput::LoopbackRequestServed {
        loopback_response: build_loopback_registry_product(
            LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(LoopbackRegistryFormDescriptor::OutboundResponse {
                    namespace: PackageNamespaceIdentifier::Npm,
                    authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                }),
                view: None,
            },
        ),
    };
    let alias = PackageHostOutput::ClientEvidenceAliasResolved {
        alias_resolution: build_client_evidence_alias_product(
            ClientEvidenceAliasProductConstructorParamsOverrides {
                form_descriptor: Some(ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                    namespace: PackageNamespaceIdentifier::Npm,
                    evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                }),
                view: None,
            },
        ),
    };
    let packument = PackageHostOutput::PortablePackumentSynthesized {
        assembled_packument: build_portable_packument_product(
            PortablePackumentProductConstructorParamsOverrides::default(),
        ),
    };

    // Act
    let actual = [
        (
            loopback.operation_kind(),
            loopback.output_slot(),
            loopback.namespace(),
        ),
        (
            alias.operation_kind(),
            alias.output_slot(),
            alias.namespace(),
        ),
        (
            packument.operation_kind(),
            packument.output_slot(),
            packument.namespace(),
        ),
    ];

    // Assert
    assert_eq!(
        actual,
        [
            (
                PackageHostOperationKind::ServeLoopbackRequest,
                PackageHostOutputSlot::LoopbackOutboundResponse,
                PackageNamespaceIdentifier::Npm,
            ),
            (
                PackageHostOperationKind::ResolveClientEvidenceAlias,
                PackageHostOutputSlot::AliasResolutionRecord,
                PackageNamespaceIdentifier::Npm,
            ),
            (
                PackageHostOperationKind::SynthesizePortablePackument,
                PackageHostOutputSlot::AssembledPortablePackument,
                PackageNamespaceIdentifier::Npm,
            ),
        ]
    );
} // output_metadata_and_namespace_match_each_variant

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-OUTPUT-FINGERPRINT-SUCCESS
/// Contract: PackageHostOutput::fingerprint delegates to the carried output product's fingerprint with or without SecretWrapper.
/// Arrange: all three outbound PackageHostOutput variants and public vs secret-backed PackageHostPortFingerprintParams.
/// Act: fingerprint each output with secret: None and secret: Some(&secret).
/// Assert: port fingerprints equal direct product fingerprints and secret-backed digests differ from public digests.
#[test]
fn output_fingerprint_delegates_secret_safely_for_all_variants() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let public_fp_params = build_package_host_port_fingerprint_params(
        None,
        PackageHostPortFingerprintParamsOverrides::default(),
    );
    let secret_fp_params = build_package_host_port_fingerprint_params(
        Some(&secret),
        PackageHostPortFingerprintParamsOverrides::default(),
    );
    let loopback_response =
        build_loopback_registry_product(LoopbackRegistryProductConstructorParamsOverrides {
            form_descriptor: Some(LoopbackRegistryFormDescriptor::OutboundResponse {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            }),
            view: None,
        });
    let alias_resolution =
        build_client_evidence_alias_product(ClientEvidenceAliasProductConstructorParamsOverrides {
            form_descriptor: Some(ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }),
            view: None,
        });
    let assembled_packument = build_portable_packument_product(
        PortablePackumentProductConstructorParamsOverrides::default(),
    );
    let loopback = PackageHostOutput::LoopbackRequestServed {
        loopback_response: loopback_response.clone(),
    };
    let alias = PackageHostOutput::ClientEvidenceAliasResolved {
        alias_resolution: alias_resolution.clone(),
    };
    let packument = PackageHostOutput::PortablePackumentSynthesized {
        assembled_packument: assembled_packument.clone(),
    };
    fn to_decl<'a>(
        p: super::interface::PackageHostPortFingerprintParams<'a>,
    ) -> ProductFingerprintParams<'a> {
        ProductFingerprintParams {
            secret: p.secret,
            digest_key: p.digest_key,
            context: p.context,
        }
    }

    // Act
    let lb_pub = loopback.fingerprint(public_fp_params);
    let lb_sec = loopback.fingerprint(secret_fp_params);
    let al_pub = alias.fingerprint(public_fp_params);
    let al_sec = alias.fingerprint(secret_fp_params);
    let pk_pub = packument.fingerprint(public_fp_params);
    let pk_sec = packument.fingerprint(secret_fp_params);

    // Assert
    assert_eq!(
        lb_pub,
        Ok(loopback_response
            .fingerprint(to_decl(public_fp_params))
            .expect("built loopback output fingerprints under valid public params"))
    );
    assert_eq!(
        lb_sec,
        Ok(loopback_response
            .fingerprint(to_decl(secret_fp_params))
            .expect("built loopback output fingerprints under valid secret params"))
    );
    assert_eq!(
        al_pub,
        Ok(alias_resolution
            .fingerprint(to_decl(public_fp_params))
            .expect("built alias output fingerprints under valid public params"))
    );
    assert_eq!(
        al_sec,
        Ok(alias_resolution
            .fingerprint(to_decl(secret_fp_params))
            .expect("built alias output fingerprints under valid secret params"))
    );
    assert_eq!(
        pk_pub,
        Ok(assembled_packument
            .fingerprint(to_decl(public_fp_params))
            .expect("built packument output fingerprints under valid public params"))
    );
    assert_eq!(
        pk_sec,
        Ok(assembled_packument
            .fingerprint(to_decl(secret_fp_params))
            .expect("built packument output fingerprints under valid secret params"))
    );
    assert_ne!(lb_pub, lb_sec);
    assert_ne!(al_pub, al_sec);
    assert_ne!(pk_pub, pk_sec);
} // output_fingerprint_delegates_secret_safely_for_all_variants

/// Covers: XA-01, BRANCH-OUTPUT-FINGERPRINT-DECLARATION-REFUSAL
/// Contract: PackageHostOutput::fingerprint wraps invalid digest_key PackageHostDeclarationError inside ValueRefusal Declaration.
/// Arrange: PortablePackumentSynthesized output and PackageHostPortFingerprintParams with empty digest_key.
/// Act: call output.fingerprint(params).
/// Assert: returns Err matching whole expected Declaration PackageHostError with preserved Error::source and empty single-use inputs.
#[test]
fn output_fingerprint_wraps_declaration_refusal_intact() {
    // Arrange
    let packument = PackageHostOutput::PortablePackumentSynthesized {
        assembled_packument: build_portable_packument_product(
            PortablePackumentProductConstructorParamsOverrides::default(),
        ),
    };
    let empty_key_params = build_package_host_port_fingerprint_params(
        None,
        PackageHostPortFingerprintParamsOverrides {
            digest_key: Some(b""),
            context: None,
        },
    );
    let expected_decl = PackageHostDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::EmptyFingerprintDigestKey,
    );
    let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::Declaration(expected_decl.clone()),
        unconsumed_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let result = packument.fingerprint(empty_key_params);

    // Assert
    assert_eq!(result, Err(expected));
    if let Err(err) = result {
        let source_decl = err
            .source()
            .and_then(|src| src.downcast_ref::<PackageHostDeclarationError>());
        assert_eq!(source_decl, Some(&expected_decl));
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    }
} // output_fingerprint_wraps_declaration_refusal_intact
