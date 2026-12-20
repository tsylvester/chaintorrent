//! Coverage-guided `libfuzzer-sys` fuzz target for `package_host_port::declaration` untrusted boundary intakes and product receipt decoders (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60` (bounded per-input length and run duration).

#![no_main]

use libfuzzer_sys::fuzz_target;
use package_host_port::declaration::{
    AliasEvidenceKind, AliasEvidencePolicy, CanonicalRegistryHost,
    CanonicalRegistryHostConstructorParams, CanonicalTarballUrl,
    CanonicalTarballUrlConstructorParams, ClientEvidenceAliasFormDescriptor,
    DecodeClientEvidenceAliasParams, DecodeLoopbackRegistryParams, DecodePortablePackumentParams,
    DistTagName, DistTagNameConstructorParams, DistTagsTrustClass, IntegrityAlgorithmIdentifier,
    LoopbackHttpMethod, LoopbackRegistryFormDescriptor, LoopbackRegistryProduct,
    LoopbackRegistryRoute, MetadataStorePolicy, PackageAliasKey, PackageAliasKeyConstructorParams,
    PackageHostAuthorityScope, PackageHostCrashRepetition, PackageHostCrossSlotRelation,
    PackageHostDomain, PackageHostEffectPosture, PackageHostEncodingVersion, PackageHostIdentifier,
    PackageHostInheritedProperty, PackageHostInnerSelection, PackageHostInputSlot,
    PackageHostOperationKind, PackageHostOutputSlot, PackageIntegrityDigest, PackageName,
    PackageNameConstructorParams, PackageNamespaceIdentifier, PackageVersion,
    PackageVersionConstructorParams, PortablePackumentFormDescriptor, PreParseRequestCeiling,
    PreParseRequestCeilingConstructorParams, RawLoopbackRequestParams,
    UpstreamRegistryAvailability, arb_malformed_client_evidence_alias_product,
    arb_malformed_loopback_registry_product, arb_malformed_portable_packument_product,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

macro_rules! check_closed_wire_codes {
    ($byte:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_wire_code($byte) {
                assert_eq!(variant.wire_code(), $byte);
                assert_eq!($ty::try_from($byte), Ok(variant));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($text:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_name($text) {
                assert_eq!(variant.name(), $text);
                assert_eq!($ty::try_from($text), Ok(variant));
            }
        )*
    };
}

fn exercise_boundary_admissions(data: &[u8]) {
    for &byte in data.iter().take(16) {
        check_closed_wire_codes!(
            byte,
            [
                PackageHostDomain,
                PackageHostIdentifier,
                PackageHostEncodingVersion,
                PackageNamespaceIdentifier,
                LoopbackHttpMethod,
                PackageHostAuthorityScope,
                AliasEvidencePolicy,
                AliasEvidenceKind,
                MetadataStorePolicy,
                DistTagsTrustClass,
                UpstreamRegistryAvailability,
                IntegrityAlgorithmIdentifier,
                PackageHostOperationKind,
                PackageHostInputSlot,
                PackageHostOutputSlot,
                PackageHostInheritedProperty,
                PackageHostCrossSlotRelation,
                PackageHostInnerSelection,
                PackageHostEffectPosture,
                PackageHostCrashRepetition,
            ]
        );
    }

    let ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
        max_bytes: 1_024,
    })
    .expect("1024 is a valid pre-parse ceiling");
    let _ = ceiling.admit_raw_bytes(data);

    let inbound_form = LoopbackRegistryFormDescriptor::InboundRequest {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        pre_parse_ceiling: ceiling,
    };
    if let Ok(product) = LoopbackRegistryProduct::try_from_raw_request(RawLoopbackRequestParams {
        form_descriptor: inbound_form,
        raw_bytes: data,
    }) {
        assert!(
            product
                .decode_receipt(DecodeLoopbackRegistryParams {
                    accepted_form: inbound_form,
                })
                .is_ok()
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                PackageHostDomain,
                PackageHostIdentifier,
                PackageHostEncodingVersion,
                PackageNamespaceIdentifier,
                LoopbackHttpMethod,
                PackageHostAuthorityScope,
                AliasEvidencePolicy,
                AliasEvidenceKind,
                MetadataStorePolicy,
                DistTagsTrustClass,
                UpstreamRegistryAvailability,
                IntegrityAlgorithmIdentifier,
                PackageHostOperationKind,
                PackageHostInputSlot,
                PackageHostOutputSlot,
                PackageHostInheritedProperty,
                PackageHostCrossSlotRelation,
                PackageHostInnerSelection,
                PackageHostEffectPosture,
                PackageHostCrashRepetition,
            ]
        );

        let _ = LoopbackRegistryRoute::try_from_request_target(text);
        let _ = PackageName::try_new(PackageNameConstructorParams {
            name: text.to_owned(),
        });
        let _ = PackageVersion::try_new(PackageVersionConstructorParams {
            version: text.to_owned(),
        });
        let _ = PackageAliasKey::try_new(PackageAliasKeyConstructorParams {
            specifier: text.to_owned(),
        });
        let _ = DistTagName::try_new(DistTagNameConstructorParams {
            tag: text.to_owned(),
        });
        if let Ok(digest) = PackageIntegrityDigest::try_from_sri_str(text) {
            assert_eq!(
                PackageIntegrityDigest::try_from_sri_str(&digest.to_sri_string()),
                Ok(digest)
            );
        }
        let _ = CanonicalRegistryHost::try_new(CanonicalRegistryHostConstructorParams {
            origin: text.to_owned(),
        });
        let _ = CanonicalTarballUrl::try_new(CanonicalTarballUrlConstructorParams {
            url: text.to_owned(),
        });
    }
}

fn exercise_malformed_product_decoders(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
        max_bytes: 1_024,
    })
    .expect("1024 is valid");

    let loopback_forms = [
        LoopbackRegistryFormDescriptor::InboundRequest {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            pre_parse_ceiling: ceiling,
        },
        LoopbackRegistryFormDescriptor::OutboundResponse {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        },
    ];
    for form in loopback_forms {
        if let Ok(tree) = arb_malformed_loopback_registry_product(form).new_tree(&mut runner) {
            let malformed = tree.current();
            assert!(
                malformed
                    .decode_receipt(DecodeLoopbackRegistryParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }

    let alias_forms = [
        ClientEvidenceAliasFormDescriptor::LookupQuery {
            namespace: PackageNamespaceIdentifier::Npm,
            evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        ClientEvidenceAliasFormDescriptor::ResolutionRecord {
            namespace: PackageNamespaceIdentifier::Npm,
            evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    ];
    for form in alias_forms {
        if let Ok(tree) = arb_malformed_client_evidence_alias_product(form).new_tree(&mut runner) {
            let malformed = tree.current();
            assert!(
                malformed
                    .decode_receipt(DecodeClientEvidenceAliasParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }

    let packument_forms = [
        PortablePackumentFormDescriptor::SynthesisInput {
            namespace: PackageNamespaceIdentifier::Npm,
            metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
            dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
            upstream_availability: UpstreamRegistryAvailability::Available,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        PortablePackumentFormDescriptor::AssembledPackument {
            namespace: PackageNamespaceIdentifier::Npm,
            metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
            dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
            upstream_availability: UpstreamRegistryAvailability::Outage,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    ];
    for form in packument_forms {
        if let Ok(tree) = arb_malformed_portable_packument_product(form).new_tree(&mut runner) {
            let malformed = tree.current();
            assert!(
                malformed
                    .decode_receipt(DecodePortablePackumentParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_boundary_admissions(bounded);
    exercise_malformed_product_decoders(&seed);
});
