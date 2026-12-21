//! Pure-data verified tarball fixture builders, replayable single-use ticket minting, and safe synchronous `std::task::Wake` future polling for [`super`].

#![allow(clippy::expect_used)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::merkle_commitment::{
    CT_MERKLE_512_4K_LEAF_BYTES, CommitmentSchemeId, CtMerkle512Root,
    CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleOutboardForm,
    MerkleOutboardProduct, MerkleOutboardProductConstructorParamsOverrides,
    MerkleOutboardViewOverrides, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParamsOverrides,
    MerkleVerifiedSliceViewOverrides, PlaintextRootDisclosureMode, build_merkle_outboard_product,
    build_merkle_outboard_view, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};

use crate::declaration::MIN_CAS_TARBALL_BYTE_LENGTH;

use super::interface::{CasContractTicketSample, CasVerifiedTarballFixture};

const LEAF_BYTES_U64: u64 = 4_096;
const _: () = assert!(CT_MERKLE_512_4K_LEAF_BYTES == 4_096);
const TWO_LEAF_MULTI_SLICE_BYTES: u64 = LEAF_BYTES_U64 + 1;
const DEFAULT_FIXTURE_BYTE_LENGTH: u64 = LEAF_BYTES_U64;
const DEFAULT_FIXTURE_ROOT_SEED: u8 = 0x5A;

struct ThreadParkWaker {
    thread: Thread,
}

impl Wake for ThreadParkWaker {
    fn wake(self: Arc<Self>) {
        self.thread.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.thread.unpark();
    }
}

/// Safely polls any `Future` to completion synchronously using `std::task::Wake` thread parking with zero `unsafe_code`.
pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::from(Arc::new(ThreadParkWaker {
        thread: thread::current(),
    }));
    let mut context = Context::from_waker(&waker);
    loop {
        match Pin::as_mut(&mut pinned).poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

const fn secret_form_for_material_kind(
    material_kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match material_kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

/// Mints a fresh move-only `Option<SingleUseWrapper>` from a replayable [`CasContractTicketSample`].
pub(super) fn mint_contract_ticket(sample: &CasContractTicketSample) -> Option<SingleUseWrapper> {
    match sample {
        CasContractTicketSample::Absent => None,
        CasContractTicketSample::PublicUnscoped {
            material_kind,
            payload_bytes,
        } => {
            let form_descriptor = SingleUseFormDescriptor::PublicUnscoped {
                material_kind: *material_kind,
                declared_byte_length: payload_bytes.len(),
            };
            Some(
                SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor,
                    material: SingleUseMaterial::Public(payload_bytes.clone()),
                })
                .expect("CasContractTicketSample::PublicUnscoped carries valid payload bytes"),
            )
        }
        CasContractTicketSample::SecretUnscoped {
            material_kind,
            payload_bytes,
        } => {
            let secret_form = secret_form_for_material_kind(*material_kind, payload_bytes.len());
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: payload_bytes.clone(),
            })
            .expect("CasContractTicketSample::SecretUnscoped carries valid secret bytes");
            Some(
                SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
                    material: SingleUseMaterial::Secret(secret),
                })
                .expect("SecretUnscoped ticket constructs validly"),
            )
        }
        CasContractTicketSample::SecretAssetScoped {
            material_kind,
            payload_bytes,
        } => {
            let secret_form = secret_form_for_material_kind(*material_kind, payload_bytes.len());
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: payload_bytes.clone(),
            })
            .expect("CasContractTicketSample::SecretAssetScoped carries valid secret bytes");
            Some(
                SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: SingleUseFormDescriptor::AssetScoped { secret_form },
                    material: SingleUseMaterial::Secret(secret),
                })
                .expect("SecretAssetScoped ticket constructs validly"),
            )
        }
        CasContractTicketSample::SecretEntitlementScoped {
            material_kind,
            payload_bytes,
        } => {
            let secret_form = secret_form_for_material_kind(*material_kind, payload_bytes.len());
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: payload_bytes.clone(),
            })
            .expect("CasContractTicketSample::SecretEntitlementScoped carries valid secret bytes");
            Some(
                SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: SingleUseFormDescriptor::EntitlementScoped { secret_form },
                    material: SingleUseMaterial::Secret(secret),
                })
                .expect("SecretEntitlementScoped ticket constructs validly"),
            )
        }
    }
}

fn build_fixture_for_shape(
    codec_kind: MerkleCodecKind,
    tarball_byte_length: u64,
    root_fill_byte: u8,
    slice_fill_byte: u8,
) -> CasVerifiedTarballFixture {
    let mut root_bytes = [root_fill_byte; MERKLE_ROOT_BYTE_LENGTH];
    if root_bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
        root_bytes[0] = 1_u8;
    }
    let verified_root =
        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes: root_bytes })
            .expect("non-zero root_bytes forms valid CtMerkle512Root");
    let merkle_root = verified_root.into_merkle_root();

    let target_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic { root: merkle_root },
    })
    .expect("PlaintextPublic MerkleRootProduct encodes validly");

    let tarball_outboard =
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: Some(MerkleOutboardForm::PlaintextPublic { codec_kind }),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Public)),
                root: Some(merkle_root),
                total_byte_length: Some(tarball_byte_length),
                outboard_bytes: None,
            })),
        });

    let slice_form = MerkleVerifiedSliceForm::PlaintextPublic { codec_kind };
    let tarball_slices = if tarball_byte_length == 0 {
        vec![build_merkle_verified_slice_product(
            MerkleVerifiedSliceProductConstructorParamsOverrides {
                form: Some(slice_form),
                view: Some(build_merkle_verified_slice_view(
                    MerkleVerifiedSliceViewOverrides {
                        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                        disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Public)),
                        root: Some(merkle_root),
                        total_byte_length: Some(0),
                        slice_start: Some(0),
                        slice_bytes: Some(Vec::new()),
                        ..Default::default()
                    },
                )),
            },
        )]
    } else {
        let mut slices = Vec::new();
        let mut offset = 0_u64;
        while offset < tarball_byte_length {
            let remaining = tarball_byte_length.saturating_sub(offset);
            let chunk_u64 = remaining.min(LEAF_BYTES_U64);
            let chunk_usize = usize::try_from(chunk_u64)
                .expect("leaf-bounded chunk length fits comfortably in usize");
            let slice = build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(slice_form),
                    view: Some(build_merkle_verified_slice_view(
                        MerkleVerifiedSliceViewOverrides {
                            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                            disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Public)),
                            root: Some(merkle_root),
                            total_byte_length: Some(tarball_byte_length),
                            slice_start: Some(offset),
                            slice_bytes: Some(vec![slice_fill_byte; chunk_usize]),
                            ..Default::default()
                        },
                    )),
                },
            );
            slices.push(slice);
            offset = offset.saturating_add(chunk_u64);
        }
        slices
    };

    CasVerifiedTarballFixture {
        codec_kind,
        tarball_byte_length,
        verified_root,
        target_root,
        tarball_outboard,
        tarball_slices,
    }
}

/// Optional field overrides for [`build_cas_verified_tarball_fixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasVerifiedTarballFixtureOverrides {
    /// Optional replacement [`MerkleCodecKind`].
    pub codec_kind: Option<MerkleCodecKind>,
    /// Optional replacement verified tarball length in bytes.
    pub tarball_byte_length: Option<u64>,
    /// Optional replacement verified [`CtMerkle512Root`].
    pub verified_root: Option<CtMerkle512Root>,
    /// Optional replacement target [`MerkleRootProduct`].
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement [`MerkleOutboardProduct`].
    pub tarball_outboard: Option<MerkleOutboardProduct>,
    /// Optional replacement contiguous verified slice stream.
    pub tarball_slices: Option<Vec<MerkleVerifiedSliceProduct>>,
}

/// Builds a valid aligned `PlaintextPublic` [`CasVerifiedTarballFixture`] defaulting to a `4_096`-byte `FieldFrame` tarball.
#[must_use]
pub fn build_cas_verified_tarball_fixture(
    overrides: CasVerifiedTarballFixtureOverrides,
) -> CasVerifiedTarballFixture {
    let codec_kind = overrides.codec_kind.unwrap_or(MerkleCodecKind::FieldFrame);
    let tarball_byte_length = overrides
        .tarball_byte_length
        .unwrap_or(DEFAULT_FIXTURE_BYTE_LENGTH);
    let base = build_fixture_for_shape(
        codec_kind,
        tarball_byte_length,
        DEFAULT_FIXTURE_ROOT_SEED,
        0x42,
    );
    CasVerifiedTarballFixture {
        codec_kind,
        tarball_byte_length,
        verified_root: overrides.verified_root.unwrap_or(base.verified_root),
        target_root: overrides.target_root.unwrap_or(base.target_root),
        tarball_outboard: overrides.tarball_outboard.unwrap_or(base.tarball_outboard),
        tarball_slices: overrides.tarball_slices.unwrap_or(base.tarball_slices),
    }
}

/// Builds the eight-entry verified tarball fixture corpus covering both `MerkleCodecKind::ALL` variants across `0`-byte empty root-leaf, `1`-byte `MIN_CAS_TARBALL_BYTE_LENGTH`, `4_096`-byte single-leaf boundary, and `4_097`-byte two-leaf multi-slice tarballs.
#[must_use]
pub fn build_cas_verified_tarball_fixture_corpus() -> Vec<CasVerifiedTarballFixture> {
    let lengths: [u64; 4] = [
        0_u64,
        MIN_CAS_TARBALL_BYTE_LENGTH,
        LEAF_BYTES_U64,
        TWO_LEAF_MULTI_SLICE_BYTES,
    ];
    let mut corpus = Vec::with_capacity(MerkleCodecKind::ALL.len().saturating_mul(lengths.len()));
    let mut seed_counter = 0x11_u8;
    for codec_kind in MerkleCodecKind::ALL {
        for length in lengths {
            let slice_fill = seed_counter.wrapping_add(0x20);
            corpus.push(build_fixture_for_shape(
                codec_kind,
                length,
                seed_counter,
                slice_fill,
            ));
            seed_counter = seed_counter.wrapping_add(1_u8);
        }
    }
    corpus
}
