//! Internal (`pub(crate)`) post-SHA-1 streaming Merkle piece and `EmptyObjectRootLeaf` verification (`CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao`) via `hashing-port/call` over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::merkle_commitment`], [`protocol_products::piece_geometry`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], and [`hashing_port::call`].
//!
//! This internal verification folder gates every candidate swarm piece and `0`-byte `EmptyObjectRootLeaf` received by `adapter-transport-rqbit` before any bytes enter local storage or are emitted to callers (`SW-01@v3`, `EC-02@v3`), while rejecting unauthenticated partial or span-divergent bytes so interrupted transfers resume cleanly over verified missing-piece windows (`SW-06@v2`).
//! It holds zero `librqbit` vendor types or runtime handles, zero `transport-port` dependencies, zero raw secret bytes per [`boundary_wrappers::secret_wrapper`], zero single-use wrapper custody per [`boundary_wrappers::single_use_wrapper`], and zero production `Default` implementations.
//! BitTorrent v1 SHA-1 piece hashes act solely as wire compatibility framing; cryptographic piece authenticity is established exclusively by verifying the candidate `MerkleVerifiedSliceProduct` against its authenticated `bytes64` `MerkleRootProduct` and `PieceGeometry` span through [`hashing_port::call`] (`HashingOperationKind::VerifySliceProof`) under `RqbitInnerHashingSelection::fixed_v1()` from [`crate::declaration`].
//!
//! Requirements:
//! - `SW-01@v3`
//! - `SW-06@v2`
//! - `EC-02@v3`
//!
//! Architectural surface and owned types (all `pub(crate)`, zero production `Default` implementations, zero `librqbit` vendor types, zero raw secret bytes, and zero shared word prefix or suffix across any closed enum's variants):
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`), each declaring `ALL` in declaration and strictly ascending nonzero `wire_code` order (`1_u8..=N`, reserving `0_u8` outside `ALL` so zero-initialized memory never aliases a valid variant), total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its named two-arm admission return alias (`Result<<Identifier>, PieceVerifierError>`):
//!   - `PieceVerifierIdentifierDomain` (`Domain`, `ObjectRole`, `TargetKind`; spellings `"domain"`, `"object_role"`, `"target_kind"`, wire codes `1_u8..=3_u8`, alias `PieceVerifierIdentifierDomainAdmissionReturn`) typing unknown-spelling and invalid-wire-code refusals without raw domain-name strings.
//!   - `RqbitVerifiedObjectRole` (`Ciphertext`, `Sidecar`; spellings `"ciphertext"`, `"sidecar"`, wire codes `1_u8`, `2_u8`, domain `PieceVerifierIdentifierDomain::ObjectRole`, alias `RqbitVerifiedObjectRoleAdmissionReturn`) narrowing `MerkleObjectRole` from [`protocol_products::merkle_commitment`] to swarm-transportable encrypted payload and sidecar roles (making `Plaintext` and `ClaimSet` unrepresentable on verified outputs) and exposing `const fn into_merkle_object_role(self) -> MerkleObjectRole`.
//!   - `PieceVerificationTargetKind` (`EmptyLeaf`, `IndexedPiece`; spellings `"empty_leaf"`, `"indexed_piece"`, wire codes `1_u8`, `2_u8`, domain `PieceVerifierIdentifierDomain::TargetKind`, alias `PieceVerificationTargetKindAdmissionReturn`) classifying `0`-byte root-leaf verification versus indexed piece verification.
//! - Target and verified-span value types (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`):
//!   - `PieceVerificationTarget` (`EmptyObjectRootLeaf`, `IndexedPiece { piece_index: PieceIndex }` over `PieceIndex` from [`protocol_products::piece_geometry`]), exposing `const fn kind(&self) -> PieceVerificationTargetKind` and `const fn offending_piece_index(&self) -> Option<u64>`.
//!   - `VerifiedPieceSpan` (`EmptyObjectRootLeaf`, `IndexedPiece { piece_index: PieceIndex, byte_offset: u64, byte_length: u32 }`), exposing `const fn kind(&self) -> PieceVerificationTargetKind`, `const fn byte_offset(&self) -> u64`, and `const fn byte_length(&self) -> u32`.
//! - Verified output value object `VerifiedPieceOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`):
//!   - Holds private `verified_bytes: HashingVerifiedBytesProduct` ([`hashing_port::declaration`]), `verified_root: MerkleRoot` ([`protocol_products::merkle_commitment`]), `object_role: RqbitVerifiedObjectRole`, `commitment_scheme_id: CommitmentSchemeId`, and `verified_span: VerifiedPieceSpan`, ensuring `VerifiedPieceOutput` values exist solely as verified outputs of `verify_transport_piece` (or `#[cfg(test)]` builders).
//!   - Exposes read-only accessors `verified_bytes(&self) -> &HashingVerifiedBytesProduct`, `into_verified_bytes(self) -> HashingVerifiedBytesProduct`, `const fn verified_root(&self) -> MerkleRoot`, `const fn object_role(&self) -> RqbitVerifiedObjectRole`, `const fn commitment_scheme_id(&self) -> CommitmentSchemeId`, and `const fn verified_span(&self) -> VerifiedPieceSpan`.
//! - Commitment-scheme to inner-hashing-member projection:
//!   - `pub(crate) const fn hashing_identifier_for_scheme(scheme_id: CommitmentSchemeId) -> HashingIdentifier` mapping `CommitmentSchemeId::CtMerkle512_4kV1` to `HashingIdentifier::CtMerkle` and `CommitmentSchemeId::Blake3Bao1k` to `HashingIdentifier::Blake3Bao` ([`hashing_port::declaration`]).
//! - Primary standalone four-slot piece-verification function surface:
//!   - `VerifyPieceDeps { pub hashing_deps: HashingCallDeps }` (`Clone`, `Debug`, zero production `Default`) holding the constructed [`hashing_port::call`] collaborator map alone.
//!   - `VerifyPieceParams { pub piece_geometry: PieceGeometry, pub target: PieceVerificationTarget }` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`) carrying the validated `PieceGeometry` from [`protocol_products::piece_geometry`] and the requested `PieceVerificationTarget`.
//!   - `VerifyPiecePayload { pub idempotency_key: StageIdempotencyKey, pub expected_root: MerkleRootProduct, pub candidate_slice: MerkleVerifiedSliceProduct }` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`) carrying the caller-issued `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], the authenticated `MerkleRootProduct`, and the untrusted candidate `MerkleVerifiedSliceProduct` from [`protocol_products::merkle_commitment`].
//!   - `VerifyPieceReturn = Result<VerifiedPieceOutput, PieceVerifierError>` and `VerifyPieceFn = fn(&VerifyPieceDeps, VerifyPieceParams, VerifyPiecePayload) -> VerifyPieceReturn`.
//!   - `pub(crate) fn verify_transport_piece(deps: &VerifyPieceDeps, params: VerifyPieceParams, payload: VerifyPiecePayload) -> VerifyPieceReturn`.
//! - Uniquely owned thread-safe internal verification error `PieceVerifierError` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero `librqbit` types, zero production `Default`):
//!   - `UnrecognizedName { domain: PieceVerifierIdentifierDomain, unrecognized_name: String }` — unknown canonical spelling at an identifier text boundary.
//!   - `InvalidWireCode { domain: PieceVerifierIdentifierDomain, wire_code: u8 }` — unknown or zero wire code at an identifier numeric boundary.
//!   - `Declaration(RqbitTransportDeclarationError)` — wired inner `hashing-port` member declaration fails `RqbitInnerHashingSelection::accepts_hashing_member` ([`crate::declaration`]), preserved unchanged.
//!   - `VerificationDefect { defect: RqbitVerificationDefectKind, offending_piece_index: Option<u64> }` — pre-dispatch or post-call role/scheme alignment, receipt framing, root/extent agreement, `EmptyObjectRootLeaf` length, or `PieceSpan` coverage refusal using `RqbitVerificationDefectKind` from [`crate::error`] so `adapter-transport-rqbit/adapter` lifts it directly into `RqbitTransportError::from_verification_defect` without `piece_verifier` depending on `transport-port`.
//!   - `Hashing { operation: HashingOperationKind, source: Box<HashingError> }` — inner `hashing-port/call` failure carrying `HashingOperationKind` from [`hashing_port::declaration`] and boxed `HashingError` from [`hashing_port::error`] unchanged (preserving opaque member-source downcasting when `CT-MERKLE-512-4K-V1` or `BLAKE3`/`Bao` rejects a SHA-1-passing Merkle-corrupt piece, or when an identifier is unwired in `HashingCallDeps`).
//!   - Rationale for separating `PieceVerifierError` from `RqbitTransportError`: `RqbitTransportError::from_verification_defect` in [`crate::error`] requires `TransportObjectErrorScope` from `transport-port`, whereas `piece_verifier` depends strictly inward on `declaration`, `error`, `boundary-wrappers`, `protocol-products`, and `hashing-port` without importing `transport-port`; carrying `RqbitTransportDeclarationError`, `RqbitVerificationDefectKind`, and `HashingError` intact lets `adapter-transport-rqbit/adapter` lift every failure into `RqbitTransportError` losslessly.
//!   - Exposes read-only accessors `const fn declaration_error(&self) -> Option<&RqbitTransportDeclarationError>`, `const fn verification_defect(&self) -> Option<RqbitVerificationDefectKind>`, `const fn offending_piece_index(&self) -> Option<u64>`, and `fn hashing_error(&self) -> Option<&HashingError>`.
//! - Behind `#[cfg(test)]`:
//!   - Standard `#[derive(Default)]` `<Type>Overrides` and `build_<type>` builders for `VerifyPieceDeps`, `VerifyPieceParams`, `VerifyPiecePayload`, and `VerifiedPieceOutput`, plus `mock_verify_transport_piece` conforming to `VerifyPieceFn`.
//!
//! Branches (closed identifier projections: `name`, `wire_code`, `RqbitVerifiedObjectRole::into_merkle_object_role`, and `hashing_identifier_for_scheme`):
//! - `BRANCH-PV-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `PieceVerifierIdentifierDomain`, `RqbitVerifiedObjectRole`, or `PieceVerificationTargetKind` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling or distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`). Dependency: none.
//!   Outcome: returns the variant's static spelling or nonzero `u8` wire code.
//! - `BRANCH-PV-ROLE-AND-SCHEME-PROJECTION`: Condition: `RqbitVerifiedObjectRole::into_merkle_object_role(self)` projects `Ciphertext` or `Sidecar`, or `hashing_identifier_for_scheme(scheme_id)` projects `CommitmentSchemeId::CtMerkle512_4kV1` or `CommitmentSchemeId::Blake3Bao1k`.
//!   Decision: exhaustive `match` maps `Ciphertext` to `MerkleObjectRole::Ciphertext`, `Sidecar` to `MerkleObjectRole::Sidecar`, `CtMerkle512_4kV1` to `HashingIdentifier::CtMerkle`, and `Blake3Bao1k` to `HashingIdentifier::Blake3Bao`. Dependency: none.
//!   Outcome: returns the projected `MerkleObjectRole` or `HashingIdentifier`.
//!
//! Branches (`try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across `PieceVerifierIdentifierDomain`, `RqbitVerifiedObjectRole`, and `PieceVerificationTargetKind`):
//! - `BRANCH-PV-IDENTIFIER-ADMIT-NAME`: Condition: boundary `name` matches a spelling in the target identifier's `ALL` slice.
//!   Decision: total scan over `ALL` compares `name` against each variant's `name()`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-PV-IDENTIFIER-REFUSE-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: total scan exhausts `ALL` without match and fails closed at the text boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(PieceVerifierError::UnrecognizedName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-PV-IDENTIFIER-ADMIT-WIRE-CODE`: Condition: boundary `wire_code` equals the nonzero `u8` wire code of a variant in the target identifier's `ALL` slice.
//!   Decision: total scan over `ALL` selects the owning variant. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-PV-IDENTIFIER-REFUSE-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code scan fails closed at the boundary. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(PieceVerifierError::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (canonical closed-set ordering and value projections across `PieceVerifierIdentifierDomain`, `RqbitVerifiedObjectRole`, `PieceVerificationTargetKind`, `PieceVerificationTarget`, `VerifiedPieceSpan`, and `VerifiedPieceOutput`):
//! - `BRANCH-PV-CLOSED-SET-ORDER-AND-PROJECTIONS`: Condition: closed-set identifiers (`ALL` slices), `PieceVerificationTarget`, or `VerifiedPieceSpan` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`, or read-only accessors are queried on `PieceVerificationTarget`, `VerifiedPieceSpan`, or `VerifiedPieceOutput`.
//!   Decision: derived `Ord` orders every closed identifier strictly in declaration and ascending `wire_code` order matching its `ALL` slice, and accessors project `kind`, `offending_piece_index`, `byte_offset`, `byte_length`, `verified_bytes`, `into_verified_bytes`, `verified_root`, `object_role`, `commitment_scheme_id`, and `verified_span` directly without cloning or panicking. Dependency: none.
//!   Outcome: returns deterministic `std::cmp::Ordering` (strictly ascending across every `ALL` slice) or the projected value/reference.
//!
//! Branches (`verify_transport_piece`):
//! - `BRANCH-VERIFY-FORM-ROLE-OR-SCHEME-ALIGNMENT-REFUSED`: Condition: `payload.expected_root.form()` is not `MerkleRootForm::Ciphertext` or `MerkleRootForm::Sidecar`, `payload.candidate_slice.form()` is not `MerkleVerifiedSliceForm::Ciphertext` or `MerkleVerifiedSliceForm::Sidecar`, or the two forms disagree on `MerkleObjectRole` or `CommitmentSchemeId`.
//!   Decision: enforces swarm-transportable `Ciphertext`/`Sidecar` role restriction and exact `(MerkleObjectRole, CommitmentSchemeId)` agreement ahead of receipt decoding or inner hashing dispatch (`SW-01@v3`, `EC-02@v3`). Dependency: `MerkleRootProduct::form`, `MerkleVerifiedSliceProduct::form`, `PieceVerificationTarget::offending_piece_index`.
//!   Outcome: returns `Err(PieceVerifierError::VerificationDefect { defect: RqbitVerificationDefectKind::SchemeAlignmentBroken, offending_piece_index })` without invoking `call_hashing`.
//! - `BRANCH-VERIFY-INNER-HASHING-DECLARATION-REFUSED`: Condition: `expected_root` and `candidate_slice` satisfy role and scheme alignment, `deps.hashing_deps.members.get(&hashing_identifier_for_scheme(scheme_id))` yields `Some(member)`, and `RqbitInnerHashingSelection::fixed_v1().accepts_hashing_member(&member.declaration)` returns `Err(declaration_error)`.
//!   Decision: validates the wired inner `hashing-port` member declaration against `RqbitInnerHashingSelection::fixed_v1()` before decoding untrusted slice bytes or invoking `call_hashing`. Dependency: `hashing_identifier_for_scheme`, `RqbitInnerHashingSelection::fixed_v1`, `RqbitInnerHashingSelection::accepts_hashing_member` from [`crate::declaration`].
//!   Outcome: returns `Err(PieceVerifierError::Declaration(declaration_error))` preserving `RqbitTransportDeclarationError` unchanged.
//! - `BRANCH-VERIFY-RECEIPT-DECODE-OR-ROOT-DISAGREEMENT-REFUSED`: Condition: role/scheme alignment and inner declaration checks pass, and either `payload.expected_root.decode_receipt` fails, `payload.candidate_slice.decode_receipt` fails, or the decoded `candidate_slice` view's `root` differs from the decoded `expected_root` `MerkleRoot`.
//!   Decision: decodes both receipts under their validated forms and verifies exact `bytes64` `MerkleRoot` agreement ahead of geometric span checks so malformed slice headers, truncated `u64le` prefixes, or mismatched roots fail closed before storage (`SW-01@v3`, `EC-02@v3`). Dependency: `MerkleRootProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(PieceVerifierError::VerificationDefect { defect: RqbitVerificationDefectKind::OutboardHeaderDisagreement, offending_piece_index })` without invoking `call_hashing`.
//! - `BRANCH-VERIFY-EMPTY-LEAF-CONTRACT-REFUSED`: Condition: `params.target` is `PieceVerificationTarget::EmptyObjectRootLeaf`, receipts decode with matching roots, and any empty-object invariant fails (`params.piece_geometry.addressable_extent().total_bytes() != 0`, `params.piece_geometry.piece_count() != 0`, `slice_view.total_byte_length != 0`, `slice_view.slice_start != 0`, `!slice_view.slice_bytes.is_empty()`, `slice_view.first_leaf_index != 0`, `slice_view.spanned_leaf_count != 1`, `slice_view.final_leaf_byte_length != 0`, `!slice_view.leading_leaf_prefix_bytes.is_empty()`, or `!slice_view.trailing_leaf_suffix_bytes.is_empty()`).
//!   Decision: enforces strict `0`-byte `EmptyObjectRootLeaf` geometry and length invariants so non-empty slices or non-empty geometries cannot pass as an empty object (`SW-01@v3`, `EC-02@v3`). Dependency: `PieceGeometry::{addressable_extent, piece_count}`, `AddressableExtent::total_bytes` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(PieceVerifierError::VerificationDefect { defect: RqbitVerificationDefectKind::EmptyLeafLengthInvalid, offending_piece_index: None })` without invoking `call_hashing`.
//! - `BRANCH-VERIFY-INDEXED-PIECE-EXTENT-OR-SPAN-REFUSED`: Condition: `params.target` is `PieceVerificationTarget::IndexedPiece { piece_index }`, receipts decode with matching roots, and either `params.piece_geometry.resolve_piece` returns `Err(_)`, `params.piece_geometry.addressable_extent().total_bytes_u64() != Some(slice_view.total_byte_length)`, `u64::try_from(piece_span.byte_offset) != Ok(slice_view.slice_start)`, `usize::try_from(piece_span.byte_length) != Ok(slice_view.slice_bytes.len())`, or `slice_view.slice_bytes.len() > MAX_VERIFIED_SLICE_BYTES`.
//!   Decision: checks total object extent equality (`OutboardHeaderDisagreement`) and exact piece-span `(byte_offset, byte_length)` coverage within `MAX_VERIFIED_SLICE_BYTES` (`PieceSpanDivergence`) so truncated, shifted, out-of-range, or over-ceiling pieces fail closed before storage (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`). Dependency: `PieceGeometry::{addressable_extent, resolve_piece}`, `AddressableExtent::total_bytes_u64` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(PieceVerifierError::VerificationDefect { defect, offending_piece_index: Some(piece_index.index()) })` (`OutboardHeaderDisagreement` on extent mismatch; `PieceSpanDivergence` on out-of-range piece index, offset/length divergence, or slice-ceiling violation) without invoking `call_hashing`.
//! - `BRANCH-VERIFY-HASHING-CALL-FAILED`: Condition: all pre-dispatch alignment, declaration, receipt, and geometry checks succeed, and `call_hashing(&deps.hashing_deps, HashingCallParams { identifier, plan_params: HashingStagePlanParams::VerifySliceProof { max_slice_bytes } }, HashingPortPayload { idempotency_key: payload.idempotency_key, envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof { expected_root: payload.expected_root, candidate_slice: payload.candidate_slice, verification_secret: None }) })` returns `Err(hashing_error)` (including when `CT-MERKLE-512-4K-V1` or `BLAKE3`/`Bao` rejects a SHA-1-passing Merkle-corrupt piece proof, or when `identifier` is unwired in `deps.hashing_deps`).
//!   Decision: boxes `hashing_error` unchanged inside `PieceVerifierError::Hashing` so opaque member-source downcasting and `HashingDisposition` remain intact (`SW-01@v3`, `EC-02@v3`). Dependency: `hashing_identifier_for_scheme`, `call_hashing` from [`hashing_port::call`].
//!   Outcome: returns `Err(PieceVerifierError::Hashing { operation: HashingOperationKind::VerifySliceProof, source: Box::new(hashing_error) })`.
//! - `BRANCH-VERIFY-POST-CALL-OUTPUT-CONFORMANCE-REFUSED`: Condition: `call_hashing` returns `Ok(output)` that is not `HashingOutput::VerifySliceProof { verified_bytes }`, or `verified_bytes.decode_receipt` under the expected `HashingVerifiedBytesForm` (`Ciphertext` or `Sidecar`, matching `scheme_id` and `max_slice_bytes`) fails, or the decoded view disagrees on `root`, `total_byte_length`, `slice_start`, or verified byte length.
//!   Decision: enforces fail-closed post-call output receipt verification before releasing any piece bytes to storage or callers (`SW-01@v3`, `EC-02@v3`). Dependency: `call_hashing` from [`hashing_port::call`], `HashingVerifiedBytesProduct::decode_receipt` from [`hashing_port::declaration`].
//!   Outcome: returns `Err(PieceVerifierError::VerificationDefect { defect: RqbitVerificationDefectKind::MerkleProofMismatch, offending_piece_index })`.
//! - `BRANCH-VERIFY-EMPTY-LEAF-SUCCESS`: Condition: `params.target` is `PieceVerificationTarget::EmptyObjectRootLeaf`, all pre-dispatch `0`-byte invariants pass, `call_hashing` (`max_slice_bytes: 0`) returns `Ok(HashingOutput::VerifySliceProof { verified_bytes })`, and `verified_bytes.decode_receipt` confirms matching `root`, `total_byte_length == 0`, `slice_start == 0`, and `verified_bytes.is_empty()`.
//!   Decision: constructs `VerifiedPieceOutput` carrying `verified_bytes`, `verified_root`, `object_role`, `commitment_scheme_id`, and `VerifiedPieceSpan::EmptyObjectRootLeaf` (`SW-01@v3`, `EC-02@v3`). Dependency: `call_hashing` from [`hashing_port::call`], `HashingVerifiedBytesProduct::decode_receipt` from [`hashing_port::declaration`].
//!   Outcome: returns `Ok(VerifiedPieceOutput)` with `verified_span() == VerifiedPieceSpan::EmptyObjectRootLeaf`.
//! - `BRANCH-VERIFY-INDEXED-PIECE-SUCCESS`: Condition: `params.target` is `PieceVerificationTarget::IndexedPiece { piece_index }`, all pre-dispatch alignment, receipt, and `PieceSpan` checks pass, `call_hashing` (`max_slice_bytes: piece_span.byte_length`) returns `Ok(HashingOutput::VerifySliceProof { verified_bytes })`, and `verified_bytes.decode_receipt` confirms matching `root`, `total_byte_length`, `slice_start == piece_span.byte_offset`, and `verified_bytes.len() == piece_span.byte_length`.
//!   Decision: constructs `VerifiedPieceOutput` carrying `verified_bytes`, `verified_root`, `object_role`, `commitment_scheme_id`, and `VerifiedPieceSpan::IndexedPiece { piece_index, byte_offset, byte_length }` (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`). Dependency: `call_hashing` from [`hashing_port::call`], `HashingVerifiedBytesProduct::decode_receipt` from [`hashing_port::declaration`].
//!   Outcome: returns `Ok(VerifiedPieceOutput)` with `verified_span() == VerifiedPieceSpan::IndexedPiece { piece_index, byte_offset, byte_length }`.
//!
//! Branches (`PieceVerifierError` inspection accessors, `std::error::Error::source`, and `std::fmt::Display`):
//! - `BRANCH-PV-ERROR-INSPECT-AND-SOURCE`: Condition: `declaration_error`, `verification_defect`, `offending_piece_index`, `hashing_error`, or `std::error::Error::source` is queried on any `PieceVerifierError` variant.
//!   Decision: exhaustive `match` borrows `Some(err)` on `Declaration` or `Hashing` (for both typed accessors and `std::error::Error::source`), projects `Some(defect)` and `offending_piece_index` on `VerificationDefect`, and returns `None` on all non-matching variants. Dependency: `AsRef::as_ref`.
//!   Outcome: returns the requested optional reference, copyable defect/index metadata, or `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-PV-ERROR-DISPLAY-SECRET-FREE`: Condition: any `PieceVerifierError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats canonical identifier spellings (`domain.name()`, `defect.name()`, `operation.name()`), non-secret wire codes, optional piece index, and wrapped upstream `Display` output with zero raw secret bytes and zero vendor error strings. Dependency: `<Identifier>::name` across local identifiers, [`crate::error`], and [`hashing_port::declaration`], plus `std::fmt::Display::fmt` on wrapped errors.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.

mod identifiers;
mod interface;
#[cfg(test)]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_verify;
#[cfg(test)]
mod test_verify_dispatch;

pub(crate) use interface::*;
#[cfg(test)]
pub(crate) use mock::*;

use hashing_port::call::{HashingCallParams, call_hashing};
use hashing_port::declaration::{
    DecodeHashingVerifiedBytesParams, HashingIdentifier, HashingInput, HashingOperationKind,
    HashingOutput, HashingStagePlanParams, HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesView,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, DecodeMerkleVerifiedSliceParams,
    MAX_VERIFIED_SLICE_BYTES, MerkleRoot, MerkleRootForm, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceView,
};
use protocol_products::piece_geometry::{PieceGeometry, ResolvePieceSpanParams};

use crate::declaration::RqbitInnerHashingSelection;
use crate::error::RqbitVerificationDefectKind;

/// Projects a [`CommitmentSchemeId`] onto its owning inner `hashing-port` [`HashingIdentifier`].
#[must_use]
pub(crate) const fn hashing_identifier_for_scheme(
    scheme_id: CommitmentSchemeId,
) -> HashingIdentifier {
    match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => HashingIdentifier::CtMerkle,
        CommitmentSchemeId::Blake3Bao1k => HashingIdentifier::Blake3Bao,
    }
}

fn align_role_and_scheme(
    root_form: MerkleRootForm,
    slice_form: MerkleVerifiedSliceForm,
    offending_piece_index: Option<u64>,
) -> Result<(RqbitVerifiedObjectRole, CommitmentSchemeId), PieceVerifierError> {
    let root_pair = match root_form {
        MerkleRootForm::Ciphertext { scheme_id, .. } => {
            (RqbitVerifiedObjectRole::Ciphertext, scheme_id)
        }
        MerkleRootForm::Sidecar { scheme_id, .. } => (RqbitVerifiedObjectRole::Sidecar, scheme_id),
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::ClaimSet { .. } => {
            return Err(PieceVerifierError::VerificationDefect {
                defect: RqbitVerificationDefectKind::SchemeAlignmentBroken,
                offending_piece_index,
            });
        }
    };
    let slice_pair = match slice_form {
        MerkleVerifiedSliceForm::Ciphertext { scheme_id, .. } => {
            (RqbitVerifiedObjectRole::Ciphertext, scheme_id)
        }
        MerkleVerifiedSliceForm::Sidecar { scheme_id, .. } => {
            (RqbitVerifiedObjectRole::Sidecar, scheme_id)
        }
        MerkleVerifiedSliceForm::PlaintextPublic { .. }
        | MerkleVerifiedSliceForm::PlaintextKeyed { .. } => {
            return Err(PieceVerifierError::VerificationDefect {
                defect: RqbitVerificationDefectKind::SchemeAlignmentBroken,
                offending_piece_index,
            });
        }
    };
    if root_pair != slice_pair {
        return Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::SchemeAlignmentBroken,
            offending_piece_index,
        });
    }
    Ok(root_pair)
}

fn validate_target_geometry(
    piece_geometry: &PieceGeometry,
    target: PieceVerificationTarget,
    slice_view: &MerkleVerifiedSliceView,
) -> Result<(VerifiedPieceSpan, u64, u64, u32), PieceVerifierError> {
    match target {
        PieceVerificationTarget::EmptyObjectRootLeaf => {
            let valid_empty = piece_geometry.addressable_extent().total_bytes() == 0_u128
                && piece_geometry.piece_count() == 0_u64
                && slice_view.total_byte_length == 0_u64
                && slice_view.slice_start == 0_u64
                && slice_view.slice_bytes.is_empty()
                && slice_view.first_leaf_index == 0_u64
                && slice_view.spanned_leaf_count == 1_u32
                && slice_view.final_leaf_byte_length == 0_u32
                && slice_view.leading_leaf_prefix_bytes.is_empty()
                && slice_view.trailing_leaf_suffix_bytes.is_empty();
            if !valid_empty {
                return Err(PieceVerifierError::VerificationDefect {
                    defect: RqbitVerificationDefectKind::EmptyLeafLengthInvalid,
                    offending_piece_index: None,
                });
            }
            Ok((VerifiedPieceSpan::EmptyObjectRootLeaf, 0_u64, 0_u64, 0_u32))
        }
        PieceVerificationTarget::IndexedPiece { piece_index } => {
            let offending = Some(piece_index.index());
            if piece_geometry.addressable_extent().total_bytes_u64()
                != Some(slice_view.total_byte_length)
            {
                return Err(PieceVerifierError::VerificationDefect {
                    defect: RqbitVerificationDefectKind::OutboardHeaderDisagreement,
                    offending_piece_index: offending,
                });
            }
            let Ok(piece_span) =
                piece_geometry.resolve_piece(ResolvePieceSpanParams { piece_index })
            else {
                return Err(PieceVerifierError::VerificationDefect {
                    defect: RqbitVerificationDefectKind::PieceSpanDivergence,
                    offending_piece_index: offending,
                });
            };
            let Ok(byte_offset) = u64::try_from(piece_span.byte_offset) else {
                return Err(PieceVerifierError::VerificationDefect {
                    defect: RqbitVerificationDefectKind::PieceSpanDivergence,
                    offending_piece_index: offending,
                });
            };
            if byte_offset != slice_view.slice_start
                || usize::try_from(piece_span.byte_length) != Ok(slice_view.slice_bytes.len())
                || slice_view.slice_bytes.len() > MAX_VERIFIED_SLICE_BYTES
            {
                return Err(PieceVerifierError::VerificationDefect {
                    defect: RqbitVerificationDefectKind::PieceSpanDivergence,
                    offending_piece_index: offending,
                });
            }
            Ok((
                VerifiedPieceSpan::IndexedPiece {
                    piece_index,
                    byte_offset,
                    byte_length: piece_span.byte_length,
                },
                slice_view.total_byte_length,
                byte_offset,
                piece_span.byte_length,
            ))
        }
    }
}

struct ExpectedVerifiedSlice {
    object_role: RqbitVerifiedObjectRole,
    scheme_id: CommitmentSchemeId,
    expected_root: MerkleRoot,
    expected_total_byte_length: u64,
    expected_slice_start: u64,
    expected_byte_length: u32,
    offending_piece_index: Option<u64>,
}

fn verify_post_call_output(
    output: HashingOutput,
    expected: ExpectedVerifiedSlice,
) -> Result<HashingVerifiedBytesProduct, PieceVerifierError> {
    let ExpectedVerifiedSlice {
        object_role,
        scheme_id,
        expected_root,
        expected_total_byte_length,
        expected_slice_start,
        expected_byte_length,
        offending_piece_index,
    } = expected;
    let HashingOutput::VerifySliceProof { verified_bytes } = output else {
        return Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::MerkleProofMismatch,
            offending_piece_index,
        });
    };
    let accepted_form = match object_role {
        RqbitVerifiedObjectRole::Ciphertext => HashingVerifiedBytesForm::Ciphertext {
            scheme_id,
            max_slice_bytes: expected_byte_length,
        },
        RqbitVerifiedObjectRole::Sidecar => HashingVerifiedBytesForm::Sidecar {
            scheme_id,
            max_slice_bytes: expected_byte_length,
        },
    };
    let Ok(decoded) =
        verified_bytes.decode_receipt(DecodeHashingVerifiedBytesParams { accepted_form })
    else {
        return Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::MerkleProofMismatch,
            offending_piece_index,
        });
    };
    let (out_root, out_total, out_start, out_len) = match (object_role, decoded.view) {
        (
            RqbitVerifiedObjectRole::Ciphertext,
            HashingVerifiedBytesView::Ciphertext {
                root,
                total_byte_length,
                slice_start,
                verified_bytes: bytes,
                ..
            },
        )
        | (
            RqbitVerifiedObjectRole::Sidecar,
            HashingVerifiedBytesView::Sidecar {
                root,
                total_byte_length,
                slice_start,
                verified_bytes: bytes,
                ..
            },
        ) => (root, total_byte_length, slice_start, bytes.len()),
        (
            RqbitVerifiedObjectRole::Ciphertext,
            HashingVerifiedBytesView::Sidecar { .. }
            | HashingVerifiedBytesView::PlaintextPublic { .. }
            | HashingVerifiedBytesView::PlaintextKeyed { .. },
        )
        | (
            RqbitVerifiedObjectRole::Sidecar,
            HashingVerifiedBytesView::Ciphertext { .. }
            | HashingVerifiedBytesView::PlaintextPublic { .. }
            | HashingVerifiedBytesView::PlaintextKeyed { .. },
        ) => {
            return Err(PieceVerifierError::VerificationDefect {
                defect: RqbitVerificationDefectKind::MerkleProofMismatch,
                offending_piece_index,
            });
        }
    };
    if out_root != expected_root
        || out_total != expected_total_byte_length
        || out_start != expected_slice_start
        || usize::try_from(expected_byte_length) != Ok(out_len)
    {
        return Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::MerkleProofMismatch,
            offending_piece_index,
        });
    }
    Ok(verified_bytes)
}

/// Primary standalone four-slot post-SHA-1 streaming Merkle piece and `EmptyObjectRootLeaf`
/// verifier dispatching `HashingOperationKind::VerifySliceProof` through [`hashing_port::call`].
pub(crate) fn verify_transport_piece(
    deps: &VerifyPieceDeps,
    params: VerifyPieceParams,
    payload: VerifyPiecePayload,
) -> VerifyPieceReturn {
    let offending_piece_index = params.target.offending_piece_index();
    let (object_role, scheme_id) = align_role_and_scheme(
        payload.expected_root.form(),
        payload.candidate_slice.form(),
        offending_piece_index,
    )?;

    let identifier = hashing_identifier_for_scheme(scheme_id);
    if let Some(member) = deps.hashing_deps.members.get(&identifier) {
        RqbitInnerHashingSelection::fixed_v1()
            .accepts_hashing_member(&member.declaration)
            .map_err(PieceVerifierError::Declaration)?;
    }

    let Ok(decoded_root) = payload
        .expected_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: payload.expected_root.form(),
        })
    else {
        return Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::OutboardHeaderDisagreement,
            offending_piece_index,
        });
    };
    let expected_merkle_root = match decoded_root.view {
        MerkleRootView::Ciphertext { root, .. } | MerkleRootView::Sidecar { root, .. } => root,
        MerkleRootView::PlaintextPublic { .. }
        | MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::ClaimSet { .. } => {
            return Err(PieceVerifierError::VerificationDefect {
                defect: RqbitVerificationDefectKind::OutboardHeaderDisagreement,
                offending_piece_index,
            });
        }
    };
    let Ok(decoded_slice) =
        payload
            .candidate_slice
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: payload.candidate_slice.form(),
            })
    else {
        return Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::OutboardHeaderDisagreement,
            offending_piece_index,
        });
    };
    if decoded_slice.view.root != expected_merkle_root {
        return Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::OutboardHeaderDisagreement,
            offending_piece_index,
        });
    }

    let (verified_span, expected_total_byte_length, expected_slice_start, expected_byte_length) =
        validate_target_geometry(&params.piece_geometry, params.target, &decoded_slice.view)?;

    let output = call_hashing(
        &deps.hashing_deps,
        HashingCallParams {
            identifier,
            plan_params: HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: expected_byte_length,
            },
        },
        HashingPortPayload {
            idempotency_key: payload.idempotency_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                expected_root: payload.expected_root,
                candidate_slice: payload.candidate_slice,
                verification_secret: None,
            }),
        },
    )
    .map_err(|source| PieceVerifierError::Hashing {
        operation: HashingOperationKind::VerifySliceProof,
        source: Box::new(source),
    })?;

    let verified_bytes = verify_post_call_output(
        output,
        ExpectedVerifiedSlice {
            object_role,
            scheme_id,
            expected_root: expected_merkle_root,
            expected_total_byte_length,
            expected_slice_start,
            expected_byte_length,
            offending_piece_index,
        },
    )?;

    Ok(VerifiedPieceOutput {
        verified_bytes,
        verified_root: expected_merkle_root,
        object_role,
        commitment_scheme_id: scheme_id,
        verified_span,
    })
}
