//! Unit tests proving `DeclarationOriginKind`, `DeclarationGraphPrimitiveError`, `DeclaredInnerSelections`, and `StaticMemberDeclaration` projections for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use chain_forms_port::declaration::{
    ChainFormsDeclarationError, ChainFormsDeclarationOverrides, ChainFormsIdentifier,
    build_chain_forms_declaration,
};
use claim_stage_port::declaration::{
    ClaimStageInnerCapability, ClaimStageMemberDeclarationOverrides,
    build_claim_stage_member_declaration,
};
use clock_port::declaration::ClockIdentifier;
use discovery_port::declaration::DiscoveryIdentifier;
use payment_port::declaration::{
    PaymentDeclarationError, PaymentMemberDeclarationOverrides, build_payment_member_declaration,
};
use protocol_products::key_commitment::SignatureSchemeId;
use seed_host_port::declaration::{
    SeedHostDeclarationOverrides, SeedHostInnerFamilyKind, build_seed_host_declaration,
};
use signature_port::declaration::{
    SignatureCollaboratorSet, SignatureIdentifier, SignatureMemberDeclarationParamsOverrides,
    build_signature_member_declaration,
};
use storage_port::declaration::{
    StorageDeclarationConstructorParamsOverrides, StorageIdentifier, StorageInnerBackingKind,
    build_storage_declaration,
};

use crate::error::OrchestratorFamilyIdentifier;
use crate::plan_intake::{AdmittedMemberSelection, all_46_family_member_selections};

use super::interface::{
    DeclarationGraphPrimitiveError, DeclarationOriginKind, DeclaredInnerSelections,
    MAX_COLLECTED_CHAIN_DECLARATIONS, MAX_DECLARED_GRAPH_MEMBERS, MAX_INNER_SELECTIONS_PER_MEMBER,
};
use super::interface_static::StaticMemberDeclaration;
use super::mock::{
    DeclaredInnerSelectionsConstructorParamsOverrides, EmptyDeclaredInnerSelectionsParamsOverrides,
    build_declared_inner_selections_constructor_params,
    build_empty_declared_inner_selections_params,
};
use super::mock_fixtures::build_static_member_declaration_for_selection;

/// Covers: IC-05@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-DECLARATION-ORIGIN-SPELLING
/// Contract: DeclarationOriginKind::ALL ranks StaticPackage ahead of PreFoldServiceRead in strictly ascending Ord order matching BTreeSet iteration and canonical lowercase snake-case spellings.
/// Arrange: DeclarationOriginKind::ALL and a BTreeSet populated in reverse order.
/// Act: compare adjacent ALL pairs, collect into a BTreeSet, and read name() for each variant.
/// Assert: adjacent ALL pairs are strictly ascending, BTreeSet iteration matches ALL identically, and names equal ["static_package", "pre_fold_service_read"].
#[test]
fn declaration_origin_kind_ordering_and_spellings_match_all() {
    // Arrange
    let reversed = [
        DeclarationOriginKind::PreFoldServiceRead,
        DeclarationOriginKind::StaticPackage,
    ];

    // Act
    let ordered: Vec<DeclarationOriginKind> = reversed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let names: Vec<&'static str> = DeclarationOriginKind::ALL
        .into_iter()
        .map(DeclarationOriginKind::name)
        .collect();

    // Assert
    assert!(DeclarationOriginKind::ALL[0] < DeclarationOriginKind::ALL[1]);
    assert_eq!(ordered.as_slice(), &DeclarationOriginKind::ALL);
    assert_eq!(names, vec!["static_package", "pre_fold_service_read"]);
    assert_eq!(MAX_DECLARED_GRAPH_MEMBERS, 256);
    assert_eq!(MAX_INNER_SELECTIONS_PER_MEMBER, 64);
    assert_eq!(MAX_COLLECTED_CHAIN_DECLARATIONS, 2);
} // declaration_origin_kind_ordering_and_spellings_match_all

/// Covers: IC-05@v2, BRANCH-DECLARATION-ORIGIN-FOR-CHAIN, BRANCH-DECLARATION-ORIGIN-FOR-STATIC
/// Contract: DeclarationOriginKind::for_family maps OrchestratorFamilyIdentifier::Chain to PreFoldServiceRead and all 45 other OrchestratorFamilyIdentifier variants to StaticPackage.
/// Arrange: all 46 variants in OrchestratorFamilyIdentifier::ALL.
/// Act: invoke DeclarationOriginKind::for_family across every OrchestratorFamilyIdentifier variant.
/// Assert: Chain maps to PreFoldServiceRead, all 45 non-Chain variants map to StaticPackage, and counts equal 1 and 45 respectively.
#[test]
fn declaration_origin_kind_for_family_classifies_all_46_families() {
    // Arrange
    let all_families = OrchestratorFamilyIdentifier::ALL;
    let mut service_read_count: usize = 0;
    let mut static_count: usize = 0;

    // Act
    let results: Vec<(OrchestratorFamilyIdentifier, DeclarationOriginKind)> = all_families
        .into_iter()
        .map(|family| (family, DeclarationOriginKind::for_family(family)))
        .collect();
    for &(family, origin) in &results {
        if family == OrchestratorFamilyIdentifier::Chain {
            assert_eq!(origin, DeclarationOriginKind::PreFoldServiceRead);
            service_read_count = service_read_count.saturating_add(1);
        } else {
            assert_eq!(origin, DeclarationOriginKind::StaticPackage);
            static_count = static_count.saturating_add(1);
        }
    }

    // Assert
    assert_eq!(service_read_count, 1);
    assert_eq!(static_count, 45);
} // declaration_origin_kind_for_family_classifies_all_46_families

/// Covers: IC-05@v2, BRANCH-PRIMITIVE-ERROR-DISPLAY, BRANCH-PRIMITIVE-ERROR-SOURCE-DELEGATE, BRANCH-PRIMITIVE-ERROR-SOURCE-LOCAL
/// Contract: DeclarationGraphPrimitiveError formats secret-free Display text across all four variants, delegates Error::source on ChainFormsDeclaration and PaymentDeclaration, and returns None on local bounds and duplicate variants.
/// Arrange: one instance of each of the four DeclarationGraphPrimitiveError variants built using real upstream ChainFormsDeclaration::validate and PaymentMemberDeclaration::validate errors.
/// Act: format each variant via Display and query std::error::Error::source on each variant.
/// Assert: Display outputs include canonical family spellings or upstream diagnostics, ChainFormsDeclaration and PaymentDeclaration expose Some(source) downcasting to the exact upstream error, and local variants expose None.
#[test]
fn primitive_error_display_and_source_cover_all_four_variants() {
    // Arrange
    let mut bad_chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::Evm),
        ..ChainFormsDeclarationOverrides::default()
    });
    bad_chain_forms.accepted_operations = &[];
    let chain_forms_err = bad_chain_forms
        .validate()
        .expect_err("empty accepted_operations must fail ChainFormsDeclaration::validate");

    let mut bad_payment =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    bad_payment.supported_chain_namespaces.clear();
    let payment_err = bad_payment.validate().expect_err(
        "empty supported_chain_namespaces must fail PaymentMemberDeclaration::validate",
    );

    let err_exceeds = DeclarationGraphPrimitiveError::InnerSelectionsExceedMaximum {
        member_family: OrchestratorFamilyIdentifier::InstallStage,
        actual_count: 65,
        max_count: MAX_INNER_SELECTIONS_PER_MEMBER,
    };
    let err_duplicate = DeclarationGraphPrimitiveError::DuplicateStaticDeclaration {
        family: OrchestratorFamilyIdentifier::Signature,
    };
    let err_chain_forms =
        DeclarationGraphPrimitiveError::ChainFormsDeclaration(chain_forms_err.clone());
    let err_payment = DeclarationGraphPrimitiveError::PaymentDeclaration(payment_err.clone());

    // Act
    let display_exceeds = err_exceeds.to_string();
    let display_duplicate = err_duplicate.to_string();
    let display_chain_forms = err_chain_forms.to_string();
    let display_payment = err_payment.to_string();
    let source_exceeds = err_exceeds.source();
    let source_duplicate = err_duplicate.source();
    let source_chain_forms = err_chain_forms.source();
    let source_payment = err_payment.source();

    // Assert
    assert!(display_exceeds.contains("install_stage"));
    assert!(display_exceeds.contains("65"));
    assert!(display_exceeds.contains("64"));
    assert!(display_duplicate.contains("signature"));
    assert!(!display_chain_forms.is_empty());
    assert!(!display_payment.is_empty());
    assert!(source_exceeds.is_none());
    assert!(source_duplicate.is_none());
    assert_eq!(
        source_chain_forms.and_then(|s| s.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&chain_forms_err)
    );
    assert_eq!(
        source_payment.and_then(|s| s.downcast_ref::<PaymentDeclarationError>()),
        Some(&payment_err)
    );
} // primitive_error_display_and_source_cover_all_four_variants

/// Covers: IC-05@v2, BRANCH-INNER-SELECTIONS-EXCEEDS-MAX
/// Contract: DeclaredInnerSelections::try_new refuses any outer member whose inner-selection target set cardinality exceeds MAX_INNER_SELECTIONS_PER_MEMBER (64) in ascending BTreeMap order.
/// Arrange: an outer member selection paired with 65 distinct AdmittedMemberSelection targets drawn from all_46_family_member_selections().
/// Act: invoke DeclaredInnerSelections::try_new on the oversized map.
/// Assert: returns Err(DeclarationGraphPrimitiveError::InnerSelectionsExceedMaximum) carrying the outer member's family, actual_count == 65, and max_count == 64.
#[test]
fn declared_inner_selections_refuses_fan_out_above_maximum() {
    // Arrange
    let outer = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let oversized_targets: BTreeSet<AdmittedMemberSelection> = all_46_family_member_selections()
        .into_iter()
        .take(MAX_INNER_SELECTIONS_PER_MEMBER.saturating_add(1))
        .collect();
    assert_eq!(
        oversized_targets.len(),
        MAX_INNER_SELECTIONS_PER_MEMBER.saturating_add(1)
    );
    let mut edges = BTreeMap::new();
    edges.insert(outer, oversized_targets);
    let params = build_declared_inner_selections_constructor_params(
        DeclaredInnerSelectionsConstructorParamsOverrides { edges: Some(edges) },
    );

    // Act
    let result = DeclaredInnerSelections::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeclarationGraphPrimitiveError::InnerSelectionsExceedMaximum {
                member_family: OrchestratorFamilyIdentifier::Clock,
                actual_count: 65,
                max_count: MAX_INNER_SELECTIONS_PER_MEMBER,
            }
        )
    );
} // declared_inner_selections_refuses_fan_out_above_maximum

/// Covers: IC-05@v2, BRANCH-INNER-SELECTIONS-VALID-AND-ACCESSORS
/// Contract: DeclaredInnerSelections::try_new admits target sets up to MAX_INNER_SELECTIONS_PER_MEMBER (64), empty constructs an empty map infallibly, and edges/inner_selections_for return shared references.
/// Arrange: an exact-ceiling 64-target inner-selection map and an EmptyDeclaredInnerSelectionsParams value.
/// Act: call DeclaredInnerSelections::try_new, DeclaredInnerSelections::empty, edges(), and inner_selections_for().
/// Assert: try_new succeeds with 64 targets accessible via edges() and inner_selections_for(), absent members return None, and empty() exposes an empty map.
#[test]
fn declared_inner_selections_admits_exact_ceiling_and_empty_constructor() {
    // Arrange
    let outer = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let absent = AdmittedMemberSelection::Entropy(entropy_port::declaration::EntropyIdentifier::Os);
    let exact_targets: BTreeSet<AdmittedMemberSelection> = all_46_family_member_selections()
        .into_iter()
        .take(MAX_INNER_SELECTIONS_PER_MEMBER)
        .collect();
    assert_eq!(exact_targets.len(), MAX_INNER_SELECTIONS_PER_MEMBER);
    let mut edges = BTreeMap::new();
    edges.insert(outer, exact_targets.clone());
    let params = build_declared_inner_selections_constructor_params(
        DeclaredInnerSelectionsConstructorParamsOverrides {
            edges: Some(edges.clone()),
        },
    );
    let empty_params = build_empty_declared_inner_selections_params(
        EmptyDeclaredInnerSelectionsParamsOverrides::default(),
    );

    // Act
    let admitted = DeclaredInnerSelections::try_new(params).expect("64 targets must admit");
    let empty = DeclaredInnerSelections::empty(empty_params);

    // Assert
    assert_eq!(admitted.edges(), &edges);
    assert_eq!(admitted.inner_selections_for(outer), Some(&exact_targets));
    assert_eq!(admitted.inner_selections_for(absent), None);
    assert!(empty.edges().is_empty());
    assert_eq!(empty.inner_selections_for(outer), None);
} // declared_inner_selections_admits_exact_ceiling_and_empty_constructor

fn expected_default_inners(
    selection: AdmittedMemberSelection,
) -> Option<BTreeSet<OrchestratorFamilyIdentifier>> {
    use AdmittedMemberSelection as S;
    use OrchestratorFamilyIdentifier as F;
    let slice: &[F] = match selection {
        S::AtRestCipher(_) => &[F::Clock, F::Entropy],
        S::ClaimStage(_) => &[
            F::Chain,
            F::ClaimVerifier,
            F::IdempotencyStore,
            F::Proof,
            F::Submission,
        ],
        S::ConsumptionStage(_) => &[
            F::Cas,
            F::Chain,
            F::Cipher,
            F::Clock,
            F::Custody,
            F::Envelope,
            F::Hashing,
            F::Kdf,
            F::Kem,
            F::SidecarStage,
            F::Signature,
        ],
        S::DeliveryStage(_) => &[
            F::Chain,
            F::Custody,
            F::Envelope,
            F::IdempotencyStore,
            F::Kem,
            F::Payment,
            F::Proof,
            F::Submission,
        ],
        S::Discovery(DiscoveryIdentifier::SeederMap) => &[F::Chain],
        S::Discovery(
            DiscoveryIdentifier::Dht
            | DiscoveryIdentifier::Local
            | DiscoveryIdentifier::Pex
            | DiscoveryIdentifier::Tracker,
        ) => &[],
        S::FirstFinderStage(_) => &[
            F::AtRestCipher,
            F::Cas,
            F::Chain,
            F::ChainForms,
            F::Cipher,
            F::Custody,
            F::Discovery,
            F::Entropy,
            F::Envelope,
            F::Hashing,
            F::IdempotencyStore,
            F::Ingest,
            F::Kem,
            F::Proof,
            F::SeedHost,
            F::SidecarStage,
            F::Signature,
            F::Submission,
            F::Transport,
        ],
        S::IdentityStage(_) => &[
            F::AtRestCipher,
            F::Chain,
            F::Custody,
            F::IdempotencyStore,
            F::Identity,
            F::PairingStage,
            F::Submission,
            F::Wallet,
        ],
        S::Ingest(_) => &[F::Hashing, F::Signature],
        S::InstallStage(_) => &[
            F::ArtifactVerifier,
            F::AtRestCipher,
            F::Cas,
            F::Chain,
            F::ChainForms,
            F::ClaimVerifier,
            F::CredentialStore,
            F::Custody,
            F::Discovery,
            F::Entropy,
            F::Envelope,
            F::Filesystem,
            F::Firewall,
            F::Hashing,
            F::IdempotencyStore,
            F::Identity,
            F::Ingest,
            F::Ipc,
            F::Kdf,
            F::Lifecycle,
            F::PackageHost,
            F::PairingStage,
            F::Payment,
            F::PlatformPaths,
            F::PublisherProof,
            F::Redirect,
            F::SeedHost,
            F::Signature,
            F::Storage,
            F::Submission,
            F::Transport,
            F::Wallet,
        ],
        S::OperatorEscalation(_) => &[F::Clock, F::IdempotencyStore],
        S::PackageHost(_) => &[F::Cas, F::Hashing, F::Storage],
        S::PairingStage(_) => &[F::AtRestCipher, F::Entropy, F::Envelope],
        S::PublishStage(_) => &[
            F::Chain,
            F::Cipher,
            F::Hashing,
            F::IdempotencyStore,
            F::Identity,
            F::Ingest,
            F::Kdf,
            F::Kem,
            F::PublisherProof,
            F::SeedHost,
            F::SidecarStage,
            F::Submission,
        ],
        S::ResolutionStage(_) => &[
            F::Cas,
            F::Chain,
            F::Clock,
            F::ConsumptionStage,
            F::Custody,
            F::Discovery,
            F::IdempotencyStore,
            F::Ingest,
            F::SeedHost,
            F::Storage,
            F::Submission,
            F::Transport,
        ],
        S::SeedHost(_) => &[F::Filesystem, F::Hashing, F::IdempotencyStore],
        S::SidecarStage(_) => &[F::Cipher, F::Hashing, F::Kdf, F::Kem],
        S::Signature(_) => &[F::Entropy],
        S::Storage(_) => &[F::Filesystem],
        S::Wallet(_) => &[F::Signature],
        S::ArtifactVerifier(_)
        | S::Cas(_)
        | S::Chain(_)
        | S::ChainForms(_)
        | S::Cipher(_)
        | S::ClaimVerifier(_)
        | S::Clock(_)
        | S::CredentialStore(_)
        | S::Custody(_)
        | S::Entropy(_)
        | S::Envelope(_)
        | S::Filesystem(_)
        | S::Firewall(_)
        | S::Hashing(_)
        | S::IdempotencyStore(_)
        | S::Identity(_)
        | S::Ipc(_)
        | S::Kdf(_)
        | S::Kem(_)
        | S::Lifecycle(_)
        | S::Payment(_)
        | S::PlatformPaths(_)
        | S::Proof(_)
        | S::PublisherProof(_)
        | S::Redirect(_)
        | S::Submission(_)
        | S::Transport(_) => return None,
    };
    Some(slice.iter().copied().collect())
}

/// Covers: IC-05@v2, BRANCH-STATIC-DECL-FAMILY-AND-SELECTION, BRANCH-STATIC-DECL-INTRINSIC-INNER-FAMILIES
/// Contract: StaticMemberDeclaration projects exact family() and selection() across all 45 static families and every member in all_46_family_member_selections(), and intrinsic_inner_families() maps all 19 inner-selecting static families (including conditional Discovery, Signature, and Storage modes plus full ClaimStage and SeedHost inner sets) and returns empty sets on all 26 leaf families.
/// Arrange: every selection from all_46_family_member_selections(), plus explicit Discovery (Dht vs SeederMap), Signature (None vs RandomSource), Storage (None vs ScopedFilesystem), full ClaimStage, and full SeedHost declarations.
/// Act: build StaticMemberDeclaration instances and read family(), selection(), and intrinsic_inner_families() across all selections and explicit variants.
/// Assert: Chain returns None, all 45 static families match family() and selection(), all 19 inner-selecting families (including full ClaimStage and SeedHost sets and conditional modes) equal their exact expected OrchestratorFamilyIdentifier sets, and all 26 leaf families return empty sets.
#[test]
fn static_member_declaration_projects_all_45_families_and_intrinsic_inners() {
    use OrchestratorFamilyIdentifier as F;

    // Arrange
    let all_selections = all_46_family_member_selections();
    let disc_dht = build_static_member_declaration_for_selection(
        AdmittedMemberSelection::Discovery(DiscoveryIdentifier::Dht),
    )
    .expect("Dht");
    let disc_seeder = build_static_member_declaration_for_selection(
        AdmittedMemberSelection::Discovery(DiscoveryIdentifier::SeederMap),
    )
    .expect("SeederMap");
    let sig_none = StaticMemberDeclaration::Signature(Box::new(
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Ed25519),
            scheme_id: Some(SignatureSchemeId::Ed25519),
            collaborator_set: Some(SignatureCollaboratorSet::None),
            ..SignatureMemberDeclarationParamsOverrides::default()
        }),
    ));
    let sig_entropy = StaticMemberDeclaration::Signature(Box::new(
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::MlDsa87),
            collaborator_set: Some(SignatureCollaboratorSet::RandomSource),
            ..SignatureMemberDeclarationParamsOverrides::default()
        }),
    ));
    let storage_none = StaticMemberDeclaration::Storage(Box::new(build_storage_declaration(
        StorageDeclarationConstructorParamsOverrides {
            member_id: Some(StorageIdentifier::Redb),
            inner_backing: Some(StorageInnerBackingKind::None),
            ..StorageDeclarationConstructorParamsOverrides::default()
        },
    )));
    let storage_fs = StaticMemberDeclaration::Storage(Box::new(build_storage_declaration(
        StorageDeclarationConstructorParamsOverrides {
            member_id: Some(StorageIdentifier::Redb),
            inner_backing: Some(StorageInnerBackingKind::ScopedFilesystem),
            ..StorageDeclarationConstructorParamsOverrides::default()
        },
    )));
    let claim_all = StaticMemberDeclaration::ClaimStage(Box::new(
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            inner_capabilities: Some(BTreeSet::from(ClaimStageInnerCapability::ALL)),
            ..ClaimStageMemberDeclarationOverrides::default()
        }),
    ));
    let seed_all = StaticMemberDeclaration::SeedHost(Box::new(build_seed_host_declaration(
        SeedHostDeclarationOverrides {
            declared_inner_families: Some(BTreeSet::from(SeedHostInnerFamilyKind::ALL)),
            ..SeedHostDeclarationOverrides::default()
        },
    )));

    // Act
    let observed: Vec<(AdmittedMemberSelection, Option<StaticMemberDeclaration>)> = all_selections
        .into_iter()
        .map(|sel| (sel, build_static_member_declaration_for_selection(sel)))
        .collect();
    let claim_all_inners = claim_all.intrinsic_inner_families();
    let seed_all_inners = seed_all.intrinsic_inner_families();

    // Assert
    let mut seen_static_families = BTreeSet::new();
    let mut inner_families_checked = BTreeSet::new();
    let mut leaf_families_checked = BTreeSet::new();
    for (selection, maybe_decl) in observed {
        if selection.family() == F::Chain {
            assert!(maybe_decl.is_none());
            continue;
        }
        let decl =
            maybe_decl.expect("every non-Chain selection must produce a StaticMemberDeclaration");
        assert_eq!(decl.family(), selection.family());
        assert_eq!(decl.selection(), selection);
        seen_static_families.insert(decl.family());
        let inners = decl.intrinsic_inner_families();
        if let Some(expected) = expected_default_inners(selection) {
            assert_eq!(
                inners,
                expected,
                "family {:?} inner mismatch",
                decl.family()
            );
            inner_families_checked.insert(decl.family());
        } else {
            assert!(
                inners.is_empty(),
                "leaf family {:?} non-empty",
                decl.family()
            );
            leaf_families_checked.insert(decl.family());
        }
    }
    assert_eq!(seen_static_families.len(), 45);
    assert_eq!(inner_families_checked.len(), 19);
    assert_eq!(leaf_families_checked.len(), 26);
    assert!(disc_dht.intrinsic_inner_families().is_empty());
    assert_eq!(
        disc_seeder.intrinsic_inner_families(),
        BTreeSet::from([F::Chain])
    );
    assert!(sig_none.intrinsic_inner_families().is_empty());
    assert_eq!(
        sig_entropy.intrinsic_inner_families(),
        BTreeSet::from([F::Entropy])
    );
    assert!(storage_none.intrinsic_inner_families().is_empty());
    assert_eq!(
        storage_fs.intrinsic_inner_families(),
        BTreeSet::from([F::Filesystem])
    );
    assert_eq!(
        claim_all_inners,
        BTreeSet::from([
            F::Chain,
            F::ClaimVerifier,
            F::IdempotencyStore,
            F::Proof,
            F::SidecarStage,
            F::Submission,
        ])
    );
    assert_eq!(
        seed_all_inners,
        BTreeSet::from([
            F::Entropy,
            F::Filesystem,
            F::Hashing,
            F::IdempotencyStore,
            F::Storage,
            F::Transport,
        ])
    );
} // static_member_declaration_projects_all_45_families_and_intrinsic_inners
