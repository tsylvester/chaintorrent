//! Operating-system entropy family member identification, draw-width bounded form descriptors, secret-wrapped random byte product forms, and member declarations over [`boundary_wrappers::secret_wrapper`].
//!
//! This leaf folder of `entropy-port` depends exclusively on [`boundary_wrappers::secret_wrapper`] and owns the member identity, draw-width domain bounds, holder-scoped least-authority handle scopes, additive-versioned request and secret-draw product wrappers, and member declaration surface consumed across `entropy-port` and every entropy-drawing concrete, adapter, and composition root:
//! - Closed family member identifier `EntropyIdentifier` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) declaring `EntropyIdentifier::Os` (`EntropyIdentifier::ALL = [EntropyIdentifier::Os]`, with zero mock or substitute variants), total canonical snake-case boundary spelling `EntropyIdentifier::name` (`"os"`), and fallible boundary admission `EntropyIdentifier::try_from_name(name: &str) -> EntropyIdentifierReturn` (`Result<EntropyIdentifier, EntropyDeclarationError>`, paired with `TryFrom<&str>`).
//! - Family draw-width domain constants `MIN_ENTROPY_DRAW_BYTE_LENGTH: usize = 1` and `MAX_ENTROPY_DRAW_BYTE_LENGTH: usize = 4096` (`4 KiB`, covering every single-call protocol seed, nonce, IV, piece-group key, capsule coin, and lattice or signature randomness draw while bounding per-call OS CSPRNG buffer work to one `4 KiB` page within `boundary_wrappers::secret_wrapper::MAX_SECRET_BYTE_LENGTH`) together with validated inclusive interval `EntropyDrawBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed solely through `EntropyDrawBounds::try_new(params: EntropyDrawBoundsConstructorParams) -> EntropyDrawBoundsReturn` (`Result<EntropyDrawBounds, EntropyDeclarationError>`) with `min_draw_byte_length`, `max_draw_byte_length`, `admits_draw_byte_length`, and sub-interval containment `encloses`.
//! - Holder-scoped least-authority handle scope `EntropyHandleScope` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `allowed_draw_bounds: EntropyDrawBounds`, constructed solely through `EntropyHandleScope::try_new(params: EntropyHandleScopeConstructorParams) -> EntropyHandleScopeReturn` (`Result<EntropyHandleScope, EntropyDeclarationError>`) against a member's `EntropyDrawBounds` and narrowed without widening via `EntropyHandleScope::try_narrow(&self, narrower_draw_bounds: EntropyDrawBounds) -> EntropyHandleScopeReturn` with `allowed_draw_bounds` and `admits_draw_byte_length`, so composition roots and adapter settings admissions scope each `IEntropyPort` handle strictly to its holder's declared draw-width interval and never permit a holder to widen its handle's scope.
//! - Stage plan parameter struct `EntropyPlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying `draw_byte_length: usize` so output forms are computable before execution from member declarations, stage plan parameters, and input form descriptors alone without reading runtime payload values.
//! - Closed bounded form descriptors `EntropyRequestFormDescriptor` (`FreshDraw { draw_byte_length: usize }`) and `EntropyDrawFormDescriptor` (`SecretRandomBytes { draw_byte_length: usize }`, mapping deterministically to `SecretFormDescriptor::EntropyDraw { declared_byte_length: draw_byte_length }` under `SecretCustodyClass::MemoryOnly`), each deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` and implementing `std::fmt::Display`.
//! - Request slot product wrapper `EntropyRequestProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding private `EntropyRequestFormDescriptor` and private `6`-byte additive-versioned canonical encoding (`ENTROPY_REQUEST_ENCODING_BYTE_LENGTH = 6`: domain-separating tag `ENTROPY_REQUEST_ENCODING_TAG = 0xE0_u8` preventing cross-slot confusion with draw frames, encoding version `ENTROPY_ENCODING_VERSION_V1 = 1_u8`, and little-endian `u32` draw byte length), built exclusively via `EntropyRequestProduct::encode(params: EncodeEntropyRequestParams) -> EntropyRequestProductReturn` from `EntropyRequestView` (`draw_byte_length: usize`) and validated on receipt via `EntropyRequestProduct::decode_receipt(&self, accepted_form: EntropyRequestFormDescriptor) -> EntropyRequestViewReturn`.
//! - Secret random-byte output product wrapper `EntropyDrawProduct` (`Clone`, `Debug`, `Display`) holding private `EntropyDrawFormDescriptor` and private `SecretWrapper` additive-versioned canonical encoding (`ENTROPY_DRAW_HEADER_BYTE_LENGTH = 6`: domain-separating tag `ENTROPY_DRAW_ENCODING_TAG = 0xE1_u8` preventing cross-slot confusion with request frames, encoding version `ENTROPY_ENCODING_VERSION_V1 = 1_u8`, little-endian `u32` draw byte length, and `draw_byte_length` random payload bytes wrapped under `SecretFormDescriptor::EntropyDraw`),
//!   built exclusively via `EntropyDrawProduct::encode(params: EncodeEntropyDrawParams) -> EntropyDrawProductReturn` from `EntropyDrawView` (`random_bytes: SecretWrapper`), validated on receipt via `EntropyDrawProduct::decode_receipt(&self, accepted_form: EntropyDrawFormDescriptor) -> EntropyDrawViewReturn`, fingerprinted without raw-byte exposure via `EntropyDrawProduct::keyed_digest(&self, params: KeyedDigestParams<'_>) -> EntropyDrawDigestReturn`, and rendering form descriptors alone in `Debug` and `Display`.
//! - Family boundary slot envelopes `EntropyInput` (`request: EntropyRequestProduct`, `REQUEST_SLOT_NAME = "request"`, `EntropyInput::input_forms(&self) -> EntropyInputForms`), `EntropyInputForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`: `request: EntropyRequestFormDescriptor`), `EntropyOutput` (`random_bytes: EntropyDrawProduct`, `RANDOM_BYTES_SLOT_NAME = "random_bytes"`, `EntropyOutput::output_forms(&self) -> EntropyOutputForms`), and `EntropyOutputForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`: `random_bytes: EntropyDrawFormDescriptor`).
//! - Closed member declaration metadata enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL`) `EntropySlotRelation` (`RequestWidthMatchesPlanDrawWidth`), `EntropyOutputInheritance` (`DrawWidthFromRequestAndPlanParams`), `EntropyInnerSelections` (`None`), `EntropyEffectProfile` (`NoIrreversibleEffect`), `EntropyPostAdmissionFailureCapability` (`MayFailPreEffectOrRefuseReceipt`), and `EntropyDeclarationOrigin` (`Static`), assembled into `EntropyDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) solely through `EntropyDeclaration::try_new(params: EntropyDeclarationConstructorParams) -> EntropyDeclarationReturn` and narrowed to a holder's admitted `EntropyHandleScope` without widening via `EntropyDeclaration::try_with_handle_scope(&self, handle_scope: EntropyHandleScope) -> EntropyDeclarationReturn`.
//! - Secret-free typed error `EntropyDeclarationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`), `#[cfg(any(test, feature = "test-support"))]` constant-time equality (`subtle::ConstantTimeEq`, `PartialEq`, `Eq`) on `EntropyDrawView`, `EncodeEntropyDrawParams`, `EntropyDrawProduct`, and `EntropyOutput`, and `#[cfg(any(test, feature = "test-support"))]` owned-object builders, multi-sample seeded request/draw product form builders, untrusted-byte malformed-product wrappers, and shrinking malformed-encoding generators (including unsupported encoding versions) with persisted regression-fixture replay seeding `fuzz/fuzz_targets/declaration.rs`.
//!
//! Requirements:
//! - `CR-05`
//!
//! Branches (`EntropyIdentifier::name`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: `self` is any closed `EntropyIdentifier` variant (`EntropyIdentifier::Os`). Decision: exhaustive `match` maps `EntropyIdentifier::Os` to `"os"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling `"os"`.
//!
//! Branches (`EntropyIdentifier::try_from_name` and `TryFrom<&str>` for `EntropyIdentifier`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-SPELLING`: Condition: `name` equals the canonical spelling of a closed `EntropyIdentifier` variant in `EntropyIdentifier::ALL` (`"os"`). Decision: compares `name` against each variant's `EntropyIdentifier::name` spelling and selects the matching typed identifier. Dependency: `EntropyIdentifier::name`. Outcome: returns `Ok(EntropyIdentifier::Os)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING`: Condition: `name` matches no variant's `EntropyIdentifier::name` spelling in `EntropyIdentifier::ALL` (empty text, non-canonical casing, surrounding whitespace, or unrecognized member text). Decision: refuses unmapped boundary text without fallback. Dependency: `EntropyIdentifier::name`. Outcome: returns `Err(EntropyDeclarationError::UnknownIdentifierSpelling)`.
//!
//! Branches (`EntropyIdentifier::fmt` for `std::fmt::Display`):
//! - `BRANCH-IDENTIFIER-DISPLAY`: Condition: `EntropyIdentifier` formatted through `std::fmt::Display` for human-readable diagnostics (never as an admitted, compared, keyed, or persisted boundary name, which calls `self.name()`). Decision: writes the canonical identifier spelling returned by `self.name()`. Dependency: `EntropyIdentifier::name` and `std::fmt::Formatter::write_str`. Outcome: writes `"os"` and returns `std::fmt::Result`.
//!
//! Branches (`EntropyDrawBounds::try_new`):
//! - `BRANCH-DRAW-BOUNDS-ZERO-MINIMUM`: Condition: `params.min_draw_byte_length < MIN_ENTROPY_DRAW_BYTE_LENGTH` (`0`). Decision: rejects zero-width minimum draw bound below `MIN_ENTROPY_DRAW_BYTE_LENGTH` (`1`). Dependency: none. Outcome: returns `Err(EntropyDeclarationError::ZeroMinDrawByteLength)`.
//! - `BRANCH-DRAW-BOUNDS-MAXIMUM-EXCEEDS-CEILING`: Condition: `params.min_draw_byte_length >= MIN_ENTROPY_DRAW_BYTE_LENGTH` and `params.max_draw_byte_length > MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`). Decision: rejects upper draw bound exceeding the family ceiling `MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`). Dependency: none. Outcome: returns `Err(EntropyDeclarationError::MaxDrawByteLengthExceedsFamilyCeiling { max_draw_byte_length: params.max_draw_byte_length, ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-DRAW-BOUNDS-INVERTED`: Condition: `params.min_draw_byte_length >= MIN_ENTROPY_DRAW_BYTE_LENGTH`, `params.max_draw_byte_length <= MAX_ENTROPY_DRAW_BYTE_LENGTH`, and `params.min_draw_byte_length > params.max_draw_byte_length`. Decision: rejects inverted draw-width interval whose minimum exceeds its maximum. Dependency: none. Outcome: returns `Err(EntropyDeclarationError::InvertedDrawBounds { min_draw_byte_length: params.min_draw_byte_length, max_draw_byte_length: params.max_draw_byte_length })`.
//! - `BRANCH-DRAW-BOUNDS-VALID`: Condition: `MIN_ENTROPY_DRAW_BYTE_LENGTH <= params.min_draw_byte_length`, `params.min_draw_byte_length <= params.max_draw_byte_length`, and `params.max_draw_byte_length <= MAX_ENTROPY_DRAW_BYTE_LENGTH`. Decision: admits the validated inclusive draw-width interval. Dependency: none. Outcome: returns `Ok(EntropyDrawBounds)` storing `min_draw_byte_length` and `max_draw_byte_length`.
//!
//! Branches (`EntropyDrawBounds::min_draw_byte_length` and `EntropyDrawBounds::max_draw_byte_length`):
//! - `BRANCH-DRAW-BOUNDS-INSPECT`: Condition: validated `EntropyDrawBounds` queried for its lower or upper draw byte width. Decision: reads `min_draw_byte_length` or `max_draw_byte_length` by value. Dependency: none. Outcome: returns the declared `usize` bound.
//!
//! Branches (`EntropyDrawBounds::admits_draw_byte_length`):
//! - `BRANCH-DRAW-BOUNDS-ADMITS-WIDTH`: Condition: `draw_byte_length >= self.min_draw_byte_length()` and `draw_byte_length <= self.max_draw_byte_length()`. Decision: confirms `draw_byte_length` lies inside the inclusive `[min_draw_byte_length, max_draw_byte_length]` interval. Dependency: `EntropyDrawBounds::min_draw_byte_length` and `EntropyDrawBounds::max_draw_byte_length`. Outcome: returns `true`.
//! - `BRANCH-DRAW-BOUNDS-REJECTS-WIDTH`: Condition: `draw_byte_length < self.min_draw_byte_length()` or `draw_byte_length > self.max_draw_byte_length()`. Decision: rejects `draw_byte_length` outside the inclusive `[min_draw_byte_length, max_draw_byte_length]` interval. Dependency: `EntropyDrawBounds::min_draw_byte_length` and `EntropyDrawBounds::max_draw_byte_length`. Outcome: returns `false`.
//!
//! Branches (`EntropyDrawBounds::encloses`):
//! - `BRANCH-DRAW-BOUNDS-ENCLOSES-SUBINTERVAL`: Condition: `candidate.min_draw_byte_length() >= self.min_draw_byte_length()` and `candidate.max_draw_byte_length() <= self.max_draw_byte_length()`. Decision: confirms `candidate` is a sub-interval of `self` that does not widen either bound. Dependency: `EntropyDrawBounds::min_draw_byte_length` and `EntropyDrawBounds::max_draw_byte_length`. Outcome: returns `true`.
//! - `BRANCH-DRAW-BOUNDS-REJECTS-WIDER-INTERVAL`: Condition: `candidate.min_draw_byte_length() < self.min_draw_byte_length()` or `candidate.max_draw_byte_length() > self.max_draw_byte_length()`. Decision: rejects `candidate` widening either the lower or upper draw bound of `self`. Dependency: `EntropyDrawBounds::min_draw_byte_length` and `EntropyDrawBounds::max_draw_byte_length`. Outcome: returns `false`.
//!
//! Branches (`EntropyHandleScope::try_new`):
//! - `BRANCH-HANDLE-SCOPE-EXCEEDS-BOUNDS`: Condition: `!params.member_draw_bounds.encloses(params.holder_draw_bounds)`. Decision: refuses a holder handle scope that widens beyond `params.member_draw_bounds`. Dependency: `EntropyDrawBounds::encloses`. Outcome: returns `Err(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds: params.member_draw_bounds, requested_bounds: params.holder_draw_bounds })`.
//! - `BRANCH-HANDLE-SCOPE-VALID`: Condition: `params.member_draw_bounds.encloses(params.holder_draw_bounds)`. Decision: constructs a least-authority handle scope bounded strictly to `params.holder_draw_bounds`. Dependency: `EntropyDrawBounds::encloses`. Outcome: returns `Ok(EntropyHandleScope)` storing `allowed_draw_bounds: params.holder_draw_bounds`.
//!
//! Branches (`EntropyHandleScope::allowed_draw_bounds`):
//! - `BRANCH-HANDLE-SCOPE-INSPECT-BOUNDS`: Condition: validated `EntropyHandleScope` queried for its admitted draw-width interval. Decision: reads `allowed_draw_bounds` by value. Dependency: none. Outcome: returns `EntropyDrawBounds` by value.
//!
//! Branches (`EntropyHandleScope::admits_draw_byte_length`):
//! - `BRANCH-HANDLE-SCOPE-ADMITS-WIDTH`: Condition: `self.allowed_draw_bounds.admits_draw_byte_length(draw_byte_length)` is `true`. Decision: confirms `draw_byte_length` lies within this handle's holder-scoped draw interval. Dependency: `EntropyDrawBounds::admits_draw_byte_length`. Outcome: returns `true`.
//! - `BRANCH-HANDLE-SCOPE-REJECTS-WIDTH`: Condition: `self.allowed_draw_bounds.admits_draw_byte_length(draw_byte_length)` is `false`. Decision: rejects `draw_byte_length` outside this handle's holder-scoped draw interval. Dependency: `EntropyDrawBounds::admits_draw_byte_length`. Outcome: returns `false`.
//!
//! Branches (`EntropyHandleScope::try_narrow`):
//! - `BRANCH-HANDLE-SCOPE-NARROW-WIDENING-REFUSED`: Condition: `!self.allowed_draw_bounds.encloses(narrower_draw_bounds)`. Decision: refuses any attempt by a holder to widen its handle's existing draw-width scope. Dependency: `EntropyDrawBounds::encloses`. Outcome: returns `Err(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds: self.allowed_draw_bounds, requested_bounds: narrower_draw_bounds })`.
//! - `BRANCH-HANDLE-SCOPE-NARROW-VALID`: Condition: `self.allowed_draw_bounds.encloses(narrower_draw_bounds)`. Decision: narrows the handle scope strictly inside `self.allowed_draw_bounds`. Dependency: `EntropyDrawBounds::encloses`. Outcome: returns `Ok(EntropyHandleScope)` storing `allowed_draw_bounds: narrower_draw_bounds`.
//!
//! Branches (`EntropyRequestFormDescriptor::draw_byte_length`):
//! - `BRANCH-REQUEST-FORM-DRAW-BYTE-LENGTH`: Condition: `self` is any closed `EntropyRequestFormDescriptor` variant (`FreshDraw { draw_byte_length }`). Decision: exhaustive `match` extracts `draw_byte_length`. Dependency: none. Outcome: returns `draw_byte_length: usize`.
//!
//! Branches (`EntropyRequestFormDescriptor::fmt` for `std::fmt::Display`):
//! - `BRANCH-REQUEST-FORM-DISPLAY`: Condition: `EntropyRequestFormDescriptor` formatted through `std::fmt::Display`. Decision: formats `entropy_request:fresh_draw:<draw_byte_length>B` from `self.draw_byte_length()`. Dependency: `EntropyRequestFormDescriptor::draw_byte_length` and `std::fmt::Formatter::write_fmt`. Outcome: writes the canonical request form-descriptor summary and returns `std::fmt::Result`.
//!
//! Branches (`EntropyDrawFormDescriptor::draw_byte_length`):
//! - `BRANCH-DRAW-FORM-DRAW-BYTE-LENGTH`: Condition: `self` is any closed `EntropyDrawFormDescriptor` variant (`SecretRandomBytes { draw_byte_length }`). Decision: exhaustive `match` extracts `draw_byte_length`. Dependency: none. Outcome: returns `draw_byte_length: usize`.
//!
//! Branches (`EntropyDrawFormDescriptor::secret_form_descriptor`):
//! - `BRANCH-DRAW-FORM-SECRET-DESCRIPTOR`: Condition: `EntropyDrawFormDescriptor` mapped to its underlying `SecretFormDescriptor`. Decision: constructs `SecretFormDescriptor::EntropyDraw { declared_byte_length: self.draw_byte_length() }`. Dependency: `EntropyDrawFormDescriptor::draw_byte_length`. Outcome: returns `SecretFormDescriptor::EntropyDraw { declared_byte_length }`.
//!
//! Branches (`EntropyDrawFormDescriptor::custody_class`):
//! - `BRANCH-DRAW-FORM-CUSTODY-CLASS`: Condition: `EntropyDrawFormDescriptor` queried for its secret custody classification. Decision: delegates custody classification to `SecretFormDescriptor::custody_class` over `self.secret_form_descriptor()`. Dependency: `EntropyDrawFormDescriptor::secret_form_descriptor` and `SecretFormDescriptor::custody_class`. Outcome: returns `SecretCustodyClass::MemoryOnly`.
//!
//! Branches (`EntropyDrawFormDescriptor::fmt` for `std::fmt::Display`):
//! - `BRANCH-DRAW-FORM-DISPLAY`: Condition: `EntropyDrawFormDescriptor` formatted through `std::fmt::Display`. Decision: formats `entropy_draw:secret_random_bytes:<draw_byte_length>B` from `self.draw_byte_length()`. Dependency: `EntropyDrawFormDescriptor::draw_byte_length` and `std::fmt::Formatter::write_fmt`. Outcome: writes the canonical draw form-descriptor summary and returns `std::fmt::Result`.
//!
//! Branches (`EntropyRequestProduct::encode`):
//! - `BRANCH-ENCODE-REQUEST-ZERO-WIDTH`: Condition: `params.form_descriptor.draw_byte_length() < MIN_ENTROPY_DRAW_BYTE_LENGTH` (`0`). Decision: refuses zero-width request form descriptor below `MIN_ENTROPY_DRAW_BYTE_LENGTH` (`1`). Dependency: `EntropyRequestFormDescriptor::draw_byte_length`. Outcome: returns `Err(EntropyDeclarationError::ZeroDrawByteLength)`.
//! - `BRANCH-ENCODE-REQUEST-EXCEEDS-MAXIMUM`: Condition: `params.form_descriptor.draw_byte_length() > MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`). Decision: refuses request form descriptor exceeding `MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`). Dependency: `EntropyRequestFormDescriptor::draw_byte_length`. Outcome: returns `Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum { draw_byte_length, max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-ENCODE-REQUEST-VIEW-WIDTH-MISMATCH`: Condition: `params.form_descriptor.draw_byte_length()` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` and `params.view.draw_byte_length != params.form_descriptor.draw_byte_length()`. Decision: refuses request view whose `draw_byte_length` disagrees with `params.form_descriptor.draw_byte_length()`. Dependency: `EntropyRequestFormDescriptor::draw_byte_length`. Outcome: returns `Err(EntropyDeclarationError::RequestViewWidthMismatch { descriptor_byte_length, view_byte_length })`.
//! - `BRANCH-ENCODE-REQUEST-VALID`: Condition: `params.form_descriptor.draw_byte_length()` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` and equals `params.view.draw_byte_length`. Decision: converts `draw_byte_length` via `u32::try_from` (returning `Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum { draw_byte_length, max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })` on conversion failure) and encodes the `6`-byte versioned canonical request frame (`ENTROPY_REQUEST_ENCODING_BYTE_LENGTH = 6`) carrying `[ENTROPY_REQUEST_ENCODING_TAG, ENTROPY_ENCODING_VERSION_V1]` (`[0xE0_u8, 1_u8]`) followed by the little-endian `u32` draw byte length. Dependency: `EntropyRequestFormDescriptor::draw_byte_length` and `u32::try_from`. Outcome: returns `Ok(EntropyRequestProduct)` holding `form_descriptor` and its private versioned canonical encoding.
//!
//! Branches (`EntropyRequestProduct::form_descriptor`):
//! - `BRANCH-INSPECT-REQUEST-FORM-DESCRIPTOR`: Condition: `EntropyRequestProduct` borrowed by shared reference. Decision: reads `form_descriptor` without exposing private encoding bytes. Dependency: none. Outcome: returns `EntropyRequestFormDescriptor` by value.
//!
//! Branches (`EntropyRequestProduct::decode_receipt`):
//! - `BRANCH-DECODE-REQUEST-ZERO-ACCEPTED-WIDTH`: Condition: `accepted_form.draw_byte_length() < MIN_ENTROPY_DRAW_BYTE_LENGTH` (`0`). Decision: refuses out-of-bounds zero-width accepted descriptor before inspecting private encoding bytes. Dependency: `EntropyRequestFormDescriptor::draw_byte_length`. Outcome: returns `Err(EntropyDeclarationError::ZeroDrawByteLength)`.
//! - `BRANCH-DECODE-REQUEST-ACCEPTED-WIDTH-EXCEEDS-MAXIMUM`: Condition: `accepted_form.draw_byte_length() > MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`). Decision: refuses out-of-bounds accepted descriptor exceeding `MAX_ENTROPY_DRAW_BYTE_LENGTH` before inspecting private encoding bytes. Dependency: `EntropyRequestFormDescriptor::draw_byte_length`. Outcome: returns `Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum { draw_byte_length, max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-DECODE-REQUEST-FORM-MISMATCH`: Condition: `accepted_form.draw_byte_length()` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` and `self.form_descriptor != accepted_form`. Decision: refuses product whose attached `EntropyRequestFormDescriptor` disagrees with `accepted_form`. Dependency: none. Outcome: returns `Err(EntropyDeclarationError::RequestFormMismatch { expected: accepted_form, actual: self.form_descriptor })`.
//! - `BRANCH-DECODE-REQUEST-INVALID-ENCODING-LENGTH`: Condition: `self.form_descriptor == accepted_form` (within bounds) and `self.encoding.len() != ENTROPY_REQUEST_ENCODING_BYTE_LENGTH` (`6`). Decision: rejects malformed request frame whose byte length is truncated or carries trailing bytes. Dependency: none. Outcome: returns `Err(EntropyDeclarationError::InvalidRequestEncodingLength { expected_byte_length: ENTROPY_REQUEST_ENCODING_BYTE_LENGTH, actual_byte_length: self.encoding.len() })`.
//! - `BRANCH-DECODE-REQUEST-INVALID-TAG`: Condition: `self.form_descriptor == accepted_form`, `self.encoding.len() == ENTROPY_REQUEST_ENCODING_BYTE_LENGTH`, and `self.encoding[0] != ENTROPY_REQUEST_ENCODING_TAG` (`0xE0_u8`). Decision: rejects malformed request frame carrying an unrecognized framing tag byte. Dependency: none. Outcome: returns `Err(EntropyDeclarationError::InvalidRequestEncodingTag { expected_tag: ENTROPY_REQUEST_ENCODING_TAG, actual_tag: self.encoding[0] })`.
//! - `BRANCH-DECODE-REQUEST-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == accepted_form`, `self.encoding.len() == ENTROPY_REQUEST_ENCODING_BYTE_LENGTH`, `self.encoding[0] == ENTROPY_REQUEST_ENCODING_TAG`, and `self.encoding[1] != ENTROPY_ENCODING_VERSION_V1` (`1_u8`). Decision: refuses request frame carrying an unrecognized or unsupported canonical encoding version. Dependency: none. Outcome: returns `Err(EntropyDeclarationError::UnsupportedRequestEncodingVersion { actual_version: self.encoding[1] })`.
//! - `BRANCH-DECODE-REQUEST-ENCODED-WIDTH-MISMATCH`: Condition: `self.form_descriptor == accepted_form`, `self.encoding.len() == ENTROPY_REQUEST_ENCODING_BYTE_LENGTH`, `self.encoding[0] == ENTROPY_REQUEST_ENCODING_TAG`, `self.encoding[1] == ENTROPY_ENCODING_VERSION_V1`, and `encoded_byte_length` decoded from `self.encoding[2..6]` via `u32::from_le_bytes` satisfies `usize::try_from(encoded_byte_length).ok() != Some(accepted_form.draw_byte_length())`. Decision: rejects malformed request frame whose encoded width disagrees with `accepted_form.draw_byte_length()`. Dependency: `u32::from_le_bytes` and `usize::try_from`. Outcome: returns `Err(EntropyDeclarationError::RequestEncodedWidthMismatch { expected_byte_length: accepted_form.draw_byte_length(), encoded_byte_length })` (`encoded_byte_length: u32`).
//! - `BRANCH-DECODE-REQUEST-VALID`: Condition: `self.form_descriptor == accepted_form` (within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`), `self.encoding.len() == ENTROPY_REQUEST_ENCODING_BYTE_LENGTH`, `self.encoding[0] == ENTROPY_REQUEST_ENCODING_TAG`, `self.encoding[1] == ENTROPY_ENCODING_VERSION_V1`, and `usize::try_from` of the little-endian `u32` in `self.encoding[2..6]` equals `Ok(accepted_form.draw_byte_length())`. Decision: admits the versioned canonical request frame and constructs `EntropyRequestView`. Dependency: `u32::from_le_bytes` and `usize::try_from`. Outcome: returns `Ok(EntropyRequestView { draw_byte_length })`.
//!
//! Branches (`EntropyDrawProduct::encode`):
//! - `BRANCH-ENCODE-DRAW-ZERO-WIDTH`: Condition: `params.form_descriptor.draw_byte_length() < MIN_ENTROPY_DRAW_BYTE_LENGTH` (`0`). Decision: refuses zero-width draw form descriptor below `MIN_ENTROPY_DRAW_BYTE_LENGTH` (`1`); dropping `params.view` scrubs its `SecretWrapper` in place. Dependency: `EntropyDrawFormDescriptor::draw_byte_length` and `SecretWrapper` `Drop`. Outcome: returns `Err(EntropyDeclarationError::ZeroDrawByteLength)`.
//! - `BRANCH-ENCODE-DRAW-EXCEEDS-MAXIMUM`: Condition: `params.form_descriptor.draw_byte_length() > MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`). Decision: refuses draw form descriptor exceeding `MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`); dropping `params.view` scrubs its `SecretWrapper` in place. Dependency: `EntropyDrawFormDescriptor::draw_byte_length` and `SecretWrapper` `Drop`. Outcome: returns `Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum { draw_byte_length, max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-ENCODE-DRAW-WRONG-MATERIAL-KIND`: Condition: `params.form_descriptor.draw_byte_length()` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` and `params.view.random_bytes.form_descriptor().material_kind() != SecretMaterialKind::EntropyDraw`. Decision: refuses non-entropy secret material so custody-protected or other secret kinds are never mislabeled as entropy draws; dropping `params.view` scrubs its `SecretWrapper`. Dependency: `SecretWrapper::form_descriptor` and `SecretFormDescriptor::material_kind`. Outcome: returns `Err(EntropyDeclarationError::UnexpectedSecretMaterialKind { actual_kind })`.
//! - `BRANCH-ENCODE-DRAW-VIEW-WIDTH-MISMATCH`: Condition: `params.form_descriptor.draw_byte_length()` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`, `material_kind() == SecretMaterialKind::EntropyDraw`, and `params.view.random_bytes.form_descriptor().declared_byte_length() != params.form_descriptor.draw_byte_length()`. Decision: refuses secret view whose declared byte length disagrees with `params.form_descriptor.draw_byte_length()`; dropping `params.view` scrubs its `SecretWrapper`. Dependency: `SecretFormDescriptor::declared_byte_length`. Outcome: returns `Err(EntropyDeclarationError::DrawViewWidthMismatch { descriptor_byte_length, actual_byte_length })`.
//! - `BRANCH-ENCODE-DRAW-VALID`: Condition: `params.form_descriptor.draw_byte_length()` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`, `params.view.random_bytes` carries `SecretMaterialKind::EntropyDraw`, and its byte length equals `params.form_descriptor.draw_byte_length()`.
//!   Decision: computes `total_byte_length` via `ENTROPY_DRAW_HEADER_BYTE_LENGTH.checked_add(draw_byte_length)` and `u32::try_from(draw_byte_length)` (returning `Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum { draw_byte_length, max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })` on overflow or narrowing failure), frames `[ENTROPY_DRAW_ENCODING_TAG, ENTROPY_ENCODING_VERSION_V1]` (`[0xE1_u8, 1_u8]`), little-endian `u32` width, and `params.view.random_bytes.expose_secret_bytes()` into a pre-sized `Vec<u8>` moved into `SecretWrapper::try_new` under `SecretFormDescriptor::EntropyDraw { declared_byte_length: total_byte_length }` (propagating any wrapper error via `EntropyDeclarationError::SecretWrapper`), and drops `params.view` to zeroize the input buffer.
//!   Dependency: `usize::checked_add`, `u32::try_from`, `SecretWrapper::expose_secret_bytes`, and `SecretWrapper::try_new`. Outcome: returns `Ok(EntropyDrawProduct)` holding `form_descriptor` and its secret-wrapped versioned canonical encoding.
//!
//! Branches (`EntropyDrawProduct::form_descriptor`):
//! - `BRANCH-INSPECT-DRAW-FORM-DESCRIPTOR`: Condition: `EntropyDrawProduct` borrowed by shared reference. Decision: reads `form_descriptor` without touching private secret bytes. Dependency: none. Outcome: returns `EntropyDrawFormDescriptor` by value.
//!
//! Branches (`EntropyDrawProduct::decode_receipt`):
//! - `BRANCH-DECODE-DRAW-ZERO-ACCEPTED-WIDTH`: Condition: `accepted_form.draw_byte_length() < MIN_ENTROPY_DRAW_BYTE_LENGTH` (`0`). Decision: refuses out-of-bounds zero-width accepted descriptor before accessing private secret bytes. Dependency: `EntropyDrawFormDescriptor::draw_byte_length`. Outcome: returns `Err(EntropyDeclarationError::ZeroDrawByteLength)`.
//! - `BRANCH-DECODE-DRAW-ACCEPTED-WIDTH-EXCEEDS-MAXIMUM`: Condition: `accepted_form.draw_byte_length() > MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`). Decision: refuses out-of-bounds accepted descriptor exceeding `MAX_ENTROPY_DRAW_BYTE_LENGTH` before accessing private secret bytes. Dependency: `EntropyDrawFormDescriptor::draw_byte_length`. Outcome: returns `Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum { draw_byte_length, max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-DECODE-DRAW-FORM-MISMATCH`: Condition: `accepted_form.draw_byte_length()` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` and `self.form_descriptor != accepted_form`. Decision: refuses product whose attached `EntropyDrawFormDescriptor` disagrees with `accepted_form`. Dependency: none. Outcome: returns `Err(EntropyDeclarationError::DrawFormMismatch { expected: accepted_form, actual: self.form_descriptor })`.
//! - `BRANCH-DECODE-DRAW-WRONG-MATERIAL-KIND`: Condition: `self.form_descriptor == accepted_form` (within bounds) and `self.encoding.form_descriptor().material_kind() != SecretMaterialKind::EntropyDraw`. Decision: rejects malformed secret wrapper whose inner `SecretMaterialKind` is not `SecretMaterialKind::EntropyDraw`. Dependency: `SecretWrapper::form_descriptor` and `SecretFormDescriptor::material_kind`. Outcome: returns `Err(EntropyDeclarationError::UnexpectedSecretMaterialKind { actual_kind })`.
//! - `BRANCH-DECODE-DRAW-TRUNCATED-HEADER`: Condition: `self.form_descriptor == accepted_form`, `material_kind() == SecretMaterialKind::EntropyDraw`, and `self.encoding.expose_secret_bytes().len() < ENTROPY_DRAW_HEADER_BYTE_LENGTH` (`6`). Decision: rejects malformed secret encoding shorter than the `6`-byte versioned canonical header frame. Dependency: `SecretWrapper::expose_secret_bytes`. Outcome: returns `Err(EntropyDeclarationError::TruncatedDrawEncodingHeader { actual_byte_length, header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH })`.
//! - `BRANCH-DECODE-DRAW-INVALID-TAG`: Condition: `self.form_descriptor == accepted_form`, `material_kind() == SecretMaterialKind::EntropyDraw`, `encoded_bytes.len() >= ENTROPY_DRAW_HEADER_BYTE_LENGTH`, and `encoded_bytes[0] != ENTROPY_DRAW_ENCODING_TAG` (`0xE1_u8`). Decision: rejects malformed secret encoding carrying an unrecognized leading tag byte. Dependency: `SecretWrapper::expose_secret_bytes`. Outcome: returns `Err(EntropyDeclarationError::InvalidDrawEncodingTag { expected_tag: ENTROPY_DRAW_ENCODING_TAG, actual_tag: encoded_bytes[0] })`.
//! - `BRANCH-DECODE-DRAW-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == accepted_form`, `material_kind() == SecretMaterialKind::EntropyDraw`, `encoded_bytes.len() >= ENTROPY_DRAW_HEADER_BYTE_LENGTH`, `encoded_bytes[0] == ENTROPY_DRAW_ENCODING_TAG`, and `encoded_bytes[1] != ENTROPY_ENCODING_VERSION_V1` (`1_u8`). Decision: refuses secret draw encoding carrying an unrecognized or unsupported canonical encoding version. Dependency: `SecretWrapper::expose_secret_bytes`. Outcome: returns `Err(EntropyDeclarationError::UnsupportedDrawEncodingVersion { actual_version: encoded_bytes[1] })`.
//! - `BRANCH-DECODE-DRAW-ENCODED-WIDTH-MISMATCH`: Condition: `self.form_descriptor == accepted_form`, `material_kind() == SecretMaterialKind::EntropyDraw`, `encoded_bytes.len() >= ENTROPY_DRAW_HEADER_BYTE_LENGTH`, `encoded_bytes[0] == ENTROPY_DRAW_ENCODING_TAG`, `encoded_bytes[1] == ENTROPY_ENCODING_VERSION_V1`, and `encoded_byte_length` decoded from `encoded_bytes[2..6]` via `u32::from_le_bytes` satisfies `usize::try_from(encoded_byte_length).ok() != Some(accepted_form.draw_byte_length())`. Decision: rejects malformed secret encoding whose framed byte-width header disagrees with `accepted_form.draw_byte_length()`. Dependency: `SecretWrapper::expose_secret_bytes`, `u32::from_le_bytes`, and `usize::try_from`. Outcome: returns `Err(EntropyDeclarationError::DrawEncodedWidthMismatch { expected_byte_length: accepted_form.draw_byte_length(), encoded_byte_length })` (`encoded_byte_length: u32`).
//! - `BRANCH-DECODE-DRAW-PAYLOAD-LENGTH-MISMATCH`: Condition: `self.form_descriptor == accepted_form`, `material_kind() == SecretMaterialKind::EntropyDraw`, header tag, encoding version, and framed byte-width match `accepted_form`, and `expected_total_byte_length` computed via `ENTROPY_DRAW_HEADER_BYTE_LENGTH.checked_add(accepted_form.draw_byte_length())` (returning `Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum { draw_byte_length: accepted_form.draw_byte_length(), max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })` on overflow) disagrees with `encoded_bytes.len()`. Decision: rejects malformed secret encoding whose total byte length disagrees with `expected_total_byte_length`. Dependency: `SecretWrapper::expose_secret_bytes` and `usize::checked_add`. Outcome: returns `Err(EntropyDeclarationError::InvalidDrawPayloadByteLength { expected_total_byte_length, actual_total_byte_length })`.
//! - `BRANCH-DECODE-DRAW-VALID`: Condition: `self.form_descriptor == accepted_form` (within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`), `material_kind() == SecretMaterialKind::EntropyDraw`, `encoded_bytes[0] == ENTROPY_DRAW_ENCODING_TAG`, `encoded_bytes[1] == ENTROPY_ENCODING_VERSION_V1`, `usize::try_from` of the little-endian `u32` in `encoded_bytes[2..6]` equals `Ok(accepted_form.draw_byte_length())`, and `ENTROPY_DRAW_HEADER_BYTE_LENGTH.checked_add(accepted_form.draw_byte_length())` equals `Some(encoded_bytes.len())`.
//!   Decision: copies `encoded_bytes[ENTROPY_DRAW_HEADER_BYTE_LENGTH..]` into an owned `Vec<u8>` moved into `SecretWrapper::try_new` under `accepted_form.secret_form_descriptor()` (`SecretCustodyClass::MemoryOnly`, propagating any wrapper error via `EntropyDeclarationError::SecretWrapper`).
//!   Dependency: `usize::checked_add`, `EntropyDrawFormDescriptor::secret_form_descriptor`, and `SecretWrapper::try_new`. Outcome: returns `Ok(EntropyDrawView { random_bytes })`.
//!
//! Branches (`EntropyDrawProduct::keyed_digest`):
//! - `BRANCH-DRAW-KEYED-DIGEST-DELEGATE-ERROR`: Condition: `params` violates a `KeyedDigestParams` bound enforced by `SecretWrapper::keyed_digest` (empty or oversized `digest_key`, empty or oversized `customization`, or oversized `context`). Decision: delegates to `self.encoding.keyed_digest(params)` and carries the resulting `SecretWrapperError` unchanged inside `EntropyDeclarationError::SecretWrapper`. Dependency: `SecretWrapper::keyed_digest`. Outcome: returns `Err(EntropyDeclarationError::SecretWrapper(error))` without exposing raw secret bytes.
//! - `BRANCH-DRAW-KEYED-DIGEST-SUCCESS`: Condition: `params` satisfies `SecretWrapper::keyed_digest` bounds over `digest_key`, `customization`, and `context`. Decision: computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` `KeyedDigest` over the secret-wrapped canonical encoding without copying or exposing raw secret bytes. Dependency: `SecretWrapper::keyed_digest`. Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`EntropyDrawView::fmt` for `std::fmt::Display`):
//! - `BRANCH-DRAW-VIEW-DISPLAY-DESCRIPTOR-ONLY`: Condition: `EntropyDrawView` formatted via `std::fmt::Display`. Decision: formats `EntropyDrawView(<secret_form_descriptor>)` from `self.random_bytes.form_descriptor()` alone without reading or emitting any secret byte. Dependency: `SecretWrapper::form_descriptor` and `std::fmt::Formatter::write_fmt`. Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`EntropyDrawProduct::fmt` for `std::fmt::Debug`):
//! - `BRANCH-DRAW-PRODUCT-DEBUG-DESCRIPTOR-ONLY`: Condition: `EntropyDrawProduct` formatted via `std::fmt::Debug` (including inside output records, errors, or direct workspace instrumentation). Decision: emits struct diagnostic output containing `form_descriptor` alone and never reads, summarizes, or formats any byte of the private `SecretWrapper` encoding. Dependency: `std::fmt::Formatter::debug_struct`. Outcome: writes form-descriptor-only `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`EntropyDrawProduct::fmt` for `std::fmt::Display`):
//! - `BRANCH-DRAW-PRODUCT-DISPLAY-DESCRIPTOR-ONLY`: Condition: `EntropyDrawProduct` formatted via `std::fmt::Display`. Decision: formats `EntropyDrawProduct(<form_descriptor>)` delegating exclusively to `EntropyDrawFormDescriptor`'s `Display` output without reading or emitting any secret byte. Dependency: `EntropyDrawFormDescriptor::fmt` and `std::fmt::Formatter::write_fmt`. Outcome: writes form-descriptor-only `Display` output and returns `std::fmt::Result`.
//!
//! Branches (`EntropyInput::input_forms` and `EntropyOutput::output_forms`):
//! - `BRANCH-INPUT-FORMS-PROJECTION`: Condition: `EntropyInput` borrowed by shared reference before acceptance checking. Decision: projects `self.request.form_descriptor()` into `EntropyInputForms { request }`. Dependency: `EntropyRequestProduct::form_descriptor`. Outcome: returns `EntropyInputForms` by value without decoding private request bytes.
//! - `BRANCH-OUTPUT-FORMS-PROJECTION`: Condition: `EntropyOutput` borrowed by shared reference for output-form inspection. Decision: projects `self.random_bytes.form_descriptor()` into `EntropyOutputForms { random_bytes }`. Dependency: `EntropyDrawProduct::form_descriptor`. Outcome: returns `EntropyOutputForms` by value without accessing private secret bytes.
//!
//! Branches (`EntropyDeclaration::try_new`):
//! - `BRANCH-DECLARATION-INVALID-DRAW-BOUNDS`: Condition: `params.min_draw_byte_length` and `params.max_draw_byte_length` violate `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` or `min_draw_byte_length <= max_draw_byte_length`. Decision: delegates draw-bound validation to `EntropyDrawBounds::try_new` and surfaces the resulting `EntropyDeclarationError` unchanged. Dependency: `EntropyDrawBounds::try_new`. Outcome: returns `Err(error)` carrying `ZeroMinDrawByteLength`, `MaxDrawByteLengthExceedsFamilyCeiling`, or `InvertedDrawBounds`.
//! - `BRANCH-DECLARATION-VALID`: Condition: `EntropyDrawBounds::try_new` admits `params.min_draw_byte_length` and `params.max_draw_byte_length`. Decision: constructs `EntropyDeclaration` binding `params.identifier`, validated `draw_bounds`, `params.slot_relation`, `params.output_inheritance`, `params.inner_selections`, `params.effect_profile`, `params.post_admission_failure`, and `params.origin`. Dependency: `EntropyDrawBounds::try_new`. Outcome: returns `Ok(EntropyDeclaration)`.
//!
//! Branches (`EntropyDeclaration` inspection accessors):
//! - `BRANCH-DECLARATION-INSPECT-FIELDS`: Condition: validated `EntropyDeclaration` queried via `identifier`, `draw_bounds`, `slot_relation`, `output_inheritance`, `inner_selections`, `effect_profile`, `post_admission_failure`, or `origin`. Decision: reads the corresponding closed field by value. Dependency: none. Outcome: returns the member declaration's typed metadata value.
//! - `BRANCH-DECLARATION-IRREVERSIBLE-EFFECT-PREDICATE`: Condition: `EntropyDeclaration::performs_irreversible_effect` evaluated during DAG fold admission. Decision: exhaustive `match` on `self.effect_profile()` maps `EntropyEffectProfile::NoIrreversibleEffect` to `false`. Dependency: `EntropyDeclaration::effect_profile`. Outcome: returns `false`.
//! - `BRANCH-DECLARATION-POST-ADMISSION-FAILURE-PREDICATE`: Condition: `EntropyDeclaration::can_fail_after_admission` evaluated during DAG fold admission. Decision: exhaustive `match` on `self.post_admission_failure()` maps `EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt` to `true`. Dependency: `EntropyDeclaration::post_admission_failure`. Outcome: returns `true`.
//!
//! Branches (`EntropyDeclaration::try_with_handle_scope`):
//! - `BRANCH-DECLARATION-WITH-HANDLE-SCOPE-EXCEEDS-BOUNDS`: Condition: `!self.draw_bounds().encloses(handle_scope.allowed_draw_bounds())`. Decision: refuses a handle scope whose draw-width interval widens beyond `self.draw_bounds()`. Dependency: `EntropyDeclaration::draw_bounds`, `EntropyHandleScope::allowed_draw_bounds`, and `EntropyDrawBounds::encloses`. Outcome: returns `Err(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds: self.draw_bounds(), requested_bounds: handle_scope.allowed_draw_bounds() })`.
//! - `BRANCH-DECLARATION-WITH-HANDLE-SCOPE-VALID`: Condition: `self.draw_bounds().encloses(handle_scope.allowed_draw_bounds())`. Decision: produces a holder-scoped `EntropyDeclaration` preserving all member metadata of `self` while narrowing `draw_bounds` to `handle_scope.allowed_draw_bounds()`. Dependency: `EntropyDeclaration::draw_bounds`, `EntropyHandleScope::allowed_draw_bounds`, and `EntropyDrawBounds::encloses`. Outcome: returns `Ok(EntropyDeclaration)` scoped to `handle_scope.allowed_draw_bounds()`.
//!
//! Branches (`EntropyDeclarationError::fmt` for `std::fmt::Display` and `EntropyDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `EntropyDeclarationError` variant formatted via `std::fmt::Display`. Decision: exhaustive `match` formats non-secret bound, handle-scope interval, tag, encoding-version, form-descriptor, or inner `SecretWrapperError` diagnostic facts without raw secret bytes. Dependency: `EntropyRequestFormDescriptor::fmt`, `EntropyDrawFormDescriptor::fmt`, `SecretMaterialKind::name`, `SecretWrapperError::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-SECRET-WRAPPER`: Condition: `std::error::Error::source` called on `EntropyDeclarationError::SecretWrapper(inner)`. Decision: exposes a shared reference to the carried `SecretWrapperError`. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-LOCAL`: Condition: `std::error::Error::source` called on any locally originated `EntropyDeclarationError` variant. Decision: exhaustive `match` identifies no lower error source. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`EntropyDrawView`, `EncodeEntropyDrawParams`, `EntropyDrawProduct`, and `EntropyOutput` `ct_eq` and `eq`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-DRAW-CT-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry identical underlying `SecretWrapper` descriptors and secret byte slices (and identical `EntropyDrawFormDescriptor` `draw_byte_length` values on `EncodeEntropyDrawParams`, `EntropyDrawProduct`, and `EntropyOutput`). Decision: delegates `EntropyDrawView::ct_eq` to `SecretWrapper::ct_eq`, combines constant-time `draw_byte_length` comparison with `EntropyDrawView::ct_eq` or `SecretWrapper::ct_eq` on `EncodeEntropyDrawParams` and `EntropyDrawProduct`, delegates `EntropyOutput::ct_eq` to `EntropyDrawProduct::ct_eq` without data-dependent early exit, and converts `subtle::Choice` via `bool::from` in `PartialEq::eq`. Dependency: `subtle::ConstantTimeEq::ct_eq`. Outcome: `ct_eq` returns `subtle::Choice` equal to `1_u8` and `PartialEq::eq` returns `true`.
//! - `BRANCH-TEST-DRAW-CT-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in any `SecretWrapper` descriptor field or secret byte (or in `EntropyDrawFormDescriptor` `draw_byte_length` on `EncodeEntropyDrawParams`, `EntropyDrawProduct`, or `EntropyOutput`). Decision: evaluates constant-time width (where carried) and `SecretWrapper::ct_eq` across both values without data-dependent early exit, yielding a zero `subtle::Choice`, and converts `subtle::Choice` via `bool::from` in `PartialEq::eq`. Dependency: `subtle::ConstantTimeEq::ct_eq`. Outcome: `ct_eq` returns `subtle::Choice` equal to `0_u8` and `PartialEq::eq` returns `false`.
//!
//! Branches (canonical closed-set ordering across `EntropyIdentifier`, `EntropyRequestFormDescriptor`, `EntropyDrawFormDescriptor`, `EntropyInputForms`, `EntropyOutputForms`, and all six declaration metadata enums):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `EntropyIdentifier`, `EntropyRequestFormDescriptor`, `EntropyDrawFormDescriptor`, `EntropyInputForms`, `EntropyOutputForms`, `EntropySlotRelation`, `EntropyOutputInheritance`, `EntropyInnerSelections`, `EntropyEffectProfile`, `EntropyPostAdmissionFailureCapability`, or `EntropyDeclarationOrigin` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration and width order matching its `ALL` slice or parameter tuple. Dependency: none. Outcome: `ALL` and ascending width sequences are strictly ascending under `Ord` and collecting reversed sequences into `BTreeSet` reproduces canonical order.

mod error_fmt;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod products;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declaration_and_errors;
#[cfg(test)]
mod test_draw_diagnostics_and_equality;
#[cfg(test)]
mod test_draw_product;
#[cfg(test)]
mod test_request_product;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};

#[cfg(any(test, feature = "test-support"))]
pub use self::interface::DeclarationFuzzSeedCorpus;
pub use self::interface::{
    ENTROPY_DRAW_ENCODING_TAG, ENTROPY_DRAW_HEADER_BYTE_LENGTH, ENTROPY_ENCODING_VERSION_V1,
    ENTROPY_REQUEST_ENCODING_BYTE_LENGTH, ENTROPY_REQUEST_ENCODING_TAG, EncodeEntropyDrawParams,
    EncodeEntropyRequestParams, EntropyDeclaration, EntropyDeclarationConstructorParams,
    EntropyDeclarationError, EntropyDeclarationOrigin, EntropyDeclarationReturn, EntropyDrawBounds,
    EntropyDrawBoundsConstructorParams, EntropyDrawBoundsReturn, EntropyDrawDigestReturn,
    EntropyDrawFormDescriptor, EntropyDrawProduct, EntropyDrawProductReturn, EntropyDrawView,
    EntropyDrawViewReturn, EntropyEffectProfile, EntropyHandleScope,
    EntropyHandleScopeConstructorParams, EntropyHandleScopeReturn, EntropyIdentifier,
    EntropyIdentifierReturn, EntropyInnerSelections, EntropyInput, EntropyInputForms,
    EntropyOutput, EntropyOutputForms, EntropyOutputInheritance, EntropyPlanParams,
    EntropyPostAdmissionFailureCapability, EntropyRequestFormDescriptor, EntropyRequestProduct,
    EntropyRequestProductReturn, EntropyRequestView, EntropyRequestViewReturn, EntropySlotRelation,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH, RANDOM_BYTES_SLOT_NAME,
    REQUEST_SLOT_NAME,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EncodeEntropyDrawParamsOverrides, EncodeEntropyRequestParamsOverrides,
    EntropyDeclarationConstructorParamsOverrides, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptorOverrides, EntropyDrawViewOverrides,
    EntropyHandleScopeConstructorParamsOverrides, EntropyInputFormsOverrides,
    EntropyInputOverrides, EntropyOutputFormsOverrides, EntropyOutputOverrides,
    EntropyPlanParamsOverrides, EntropyRequestFormDescriptorOverrides, EntropyRequestViewOverrides,
    MalformedEntropyDrawCase, MalformedEntropyRequestCase, build_encode_entropy_draw_params,
    build_encode_entropy_request_params, build_entropy_declaration,
    build_entropy_declaration_constructor_params, build_entropy_draw_bounds,
    build_entropy_draw_bounds_constructor_params, build_entropy_draw_form_descriptor,
    build_entropy_draw_product, build_entropy_draw_view, build_entropy_handle_scope,
    build_entropy_handle_scope_constructor_params, build_entropy_input, build_entropy_input_forms,
    build_entropy_output, build_entropy_output_forms, build_entropy_plan_params,
    build_entropy_request_form_descriptor, build_entropy_request_product,
    build_entropy_request_view, build_seeded_entropy_draw_form_samples,
    build_seeded_entropy_request_form_samples, declaration_fuzz_seed_corpus,
    malformed_entropy_draw_product_strategy, malformed_entropy_request_product_strategy,
    persisted_malformed_entropy_draw_regressions, persisted_malformed_entropy_request_regressions,
    secret_form_descriptor_for_fuzz_selector, valid_entropy_draw_product_strategy,
    valid_entropy_request_product_strategy, wrap_malformed_entropy_draw_product,
    wrap_malformed_entropy_request_product,
};

const fn check_enclosed(
    allowed_bounds: EntropyDrawBounds,
    requested_bounds: EntropyDrawBounds,
) -> EntropyDrawBoundsReturn {
    if allowed_bounds.encloses(requested_bounds) {
        Ok(requested_bounds)
    } else {
        Err(EntropyDeclarationError::HandleScopeExceedsBounds {
            allowed_bounds,
            requested_bounds,
        })
    }
}

impl EntropyIdentifier {
    /// Closed list of every operating-system entropy family member identifier.
    pub const ALL: [Self; 1] = [Self::Os];

    /// Returns the total canonical snake-case boundary spelling for this identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Os => "os",
        }
    }

    /// Admits canonical boundary text into its typed [`EntropyIdentifier`].
    pub fn try_from_name(name: &str) -> EntropyIdentifierReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(EntropyDeclarationError::UnknownIdentifierSpelling)
    }
}

impl TryFrom<&str> for EntropyIdentifier {
    type Error = EntropyDeclarationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl std::fmt::Display for EntropyIdentifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl EntropyDrawBounds {
    /// Validates and constructs an inclusive draw-width interval within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`.
    pub const fn try_new(params: EntropyDrawBoundsConstructorParams) -> EntropyDrawBoundsReturn {
        if params.min_draw_byte_length < MIN_ENTROPY_DRAW_BYTE_LENGTH {
            return Err(EntropyDeclarationError::ZeroMinDrawByteLength);
        }
        if params.max_draw_byte_length > MAX_ENTROPY_DRAW_BYTE_LENGTH {
            return Err(
                EntropyDeclarationError::MaxDrawByteLengthExceedsFamilyCeiling {
                    max_draw_byte_length: params.max_draw_byte_length,
                    ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
                },
            );
        }
        if params.min_draw_byte_length > params.max_draw_byte_length {
            return Err(EntropyDeclarationError::InvertedDrawBounds {
                min_draw_byte_length: params.min_draw_byte_length,
                max_draw_byte_length: params.max_draw_byte_length,
            });
        }
        Ok(Self {
            min_draw_byte_length: params.min_draw_byte_length,
            max_draw_byte_length: params.max_draw_byte_length,
        })
    }

    /// Returns the inclusive lower draw byte width bound.
    #[must_use]
    pub const fn min_draw_byte_length(&self) -> usize {
        self.min_draw_byte_length
    }

    /// Returns the inclusive upper draw byte width bound.
    #[must_use]
    pub const fn max_draw_byte_length(&self) -> usize {
        self.max_draw_byte_length
    }

    /// Returns `true` when `draw_byte_length` lies inside `[min_draw_byte_length, max_draw_byte_length]`.
    #[must_use]
    pub const fn admits_draw_byte_length(&self, draw_byte_length: usize) -> bool {
        draw_byte_length >= self.min_draw_byte_length()
            && draw_byte_length <= self.max_draw_byte_length()
    }

    /// Returns `true` when `candidate` is a sub-interval of `self` without widening either bound.
    #[must_use]
    pub const fn encloses(&self, candidate: Self) -> bool {
        candidate.min_draw_byte_length() >= self.min_draw_byte_length()
            && candidate.max_draw_byte_length() <= self.max_draw_byte_length()
    }
}

impl EntropyHandleScope {
    /// Constructs a least-authority handle scope bounded strictly within `params.member_draw_bounds`.
    pub const fn try_new(params: EntropyHandleScopeConstructorParams) -> EntropyHandleScopeReturn {
        match check_enclosed(params.member_draw_bounds, params.holder_draw_bounds) {
            Ok(allowed_draw_bounds) => Ok(Self {
                allowed_draw_bounds,
            }),
            Err(error) => Err(error),
        }
    }

    /// Returns this handle's admitted draw-width interval.
    #[must_use]
    pub const fn allowed_draw_bounds(&self) -> EntropyDrawBounds {
        self.allowed_draw_bounds
    }

    /// Returns `true` when `draw_byte_length` lies within this handle's draw-width interval.
    #[must_use]
    pub const fn admits_draw_byte_length(&self, draw_byte_length: usize) -> bool {
        self.allowed_draw_bounds
            .admits_draw_byte_length(draw_byte_length)
    }

    /// Narrows this handle scope without permitting any widening beyond `self.allowed_draw_bounds`.
    pub const fn try_narrow(
        &self,
        narrower_draw_bounds: EntropyDrawBounds,
    ) -> EntropyHandleScopeReturn {
        match check_enclosed(self.allowed_draw_bounds, narrower_draw_bounds) {
            Ok(allowed_draw_bounds) => Ok(Self {
                allowed_draw_bounds,
            }),
            Err(error) => Err(error),
        }
    }
}

impl EntropyRequestFormDescriptor {
    /// Extracts the declared `draw_byte_length` from this closed request form descriptor.
    #[must_use]
    pub const fn draw_byte_length(self) -> usize {
        match self {
            Self::FreshDraw { draw_byte_length } => draw_byte_length,
        }
    }
}

impl std::fmt::Display for EntropyRequestFormDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "entropy_request:fresh_draw:{}B", self.draw_byte_length())
    }
}

impl EntropyDrawFormDescriptor {
    /// Extracts the declared `draw_byte_length` from this closed draw form descriptor.
    #[must_use]
    pub const fn draw_byte_length(self) -> usize {
        match self {
            Self::SecretRandomBytes { draw_byte_length } => draw_byte_length,
        }
    }

    /// Maps this draw form descriptor to its underlying `SecretFormDescriptor::EntropyDraw`.
    #[must_use]
    pub const fn secret_form_descriptor(self) -> SecretFormDescriptor {
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: self.draw_byte_length(),
        }
    }

    /// Returns the memory-only [`SecretCustodyClass`] governing this draw form descriptor.
    #[must_use]
    pub const fn custody_class(self) -> SecretCustodyClass {
        self.secret_form_descriptor().custody_class()
    }
}

impl std::fmt::Display for EntropyDrawFormDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "entropy_draw:secret_random_bytes:{}B",
            self.draw_byte_length()
        )
    }
}

impl EntropyDeclaration {
    /// Validates `params` draw bounds and constructs a member [`EntropyDeclaration`].
    pub const fn try_new(params: EntropyDeclarationConstructorParams) -> EntropyDeclarationReturn {
        let draw_bounds = match EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: params.min_draw_byte_length,
            max_draw_byte_length: params.max_draw_byte_length,
        }) {
            Ok(bounds) => bounds,
            Err(error) => return Err(error),
        };
        Ok(Self {
            identifier: params.identifier,
            draw_bounds,
            slot_relation: params.slot_relation,
            output_inheritance: params.output_inheritance,
            inner_selections: params.inner_selections,
            effect_profile: params.effect_profile,
            post_admission_failure: params.post_admission_failure,
            origin: params.origin,
        })
    }

    /// Returns this declaration's closed [`EntropyIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> EntropyIdentifier {
        self.identifier
    }

    /// Returns this declaration's validated [`EntropyDrawBounds`].
    #[must_use]
    pub const fn draw_bounds(&self) -> EntropyDrawBounds {
        self.draw_bounds
    }

    /// Returns this declaration's closed [`EntropySlotRelation`].
    #[must_use]
    pub const fn slot_relation(&self) -> EntropySlotRelation {
        self.slot_relation
    }

    /// Returns this declaration's closed [`EntropyOutputInheritance`].
    #[must_use]
    pub const fn output_inheritance(&self) -> EntropyOutputInheritance {
        self.output_inheritance
    }

    /// Returns this declaration's closed [`EntropyInnerSelections`].
    #[must_use]
    pub const fn inner_selections(&self) -> EntropyInnerSelections {
        self.inner_selections
    }

    /// Returns this declaration's closed [`EntropyEffectProfile`].
    #[must_use]
    pub const fn effect_profile(&self) -> EntropyEffectProfile {
        self.effect_profile
    }

    /// Returns this declaration's closed [`EntropyPostAdmissionFailureCapability`].
    #[must_use]
    pub const fn post_admission_failure(&self) -> EntropyPostAdmissionFailureCapability {
        self.post_admission_failure
    }

    /// Returns this declaration's closed [`EntropyDeclarationOrigin`].
    #[must_use]
    pub const fn origin(&self) -> EntropyDeclarationOrigin {
        self.origin
    }

    /// Evaluates whether this member performs an irreversible domain side effect (`false`).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        match self.effect_profile() {
            EntropyEffectProfile::NoIrreversibleEffect => false,
        }
    }

    /// Evaluates whether this member can raise a failure or receipt refusal after plan admission (`true`).
    #[must_use]
    pub const fn can_fail_after_admission(&self) -> bool {
        match self.post_admission_failure() {
            EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt => true,
        }
    }

    /// Narrows `draw_bounds` to `handle_scope.allowed_draw_bounds()` without permitting widening.
    pub const fn try_with_handle_scope(
        &self,
        handle_scope: EntropyHandleScope,
    ) -> EntropyDeclarationReturn {
        match check_enclosed(self.draw_bounds(), handle_scope.allowed_draw_bounds()) {
            Ok(draw_bounds) => Ok(Self {
                draw_bounds,
                ..*self
            }),
            Err(error) => Err(error),
        }
    }
}

impl EntropySlotRelation {
    /// Complete ordered array of all closed [`EntropySlotRelation`] variants.
    pub const ALL: [Self; 1] = [Self::RequestWidthMatchesPlanDrawWidth];
}

impl EntropyOutputInheritance {
    /// Complete ordered array of all closed [`EntropyOutputInheritance`] variants.
    pub const ALL: [Self; 1] = [Self::DrawWidthFromRequestAndPlanParams];
}

impl EntropyInnerSelections {
    /// Complete ordered array of all closed [`EntropyInnerSelections`] variants.
    pub const ALL: [Self; 1] = [Self::None];
}

impl EntropyEffectProfile {
    /// Complete ordered array of all closed [`EntropyEffectProfile`] variants.
    pub const ALL: [Self; 1] = [Self::NoIrreversibleEffect];
}

impl EntropyPostAdmissionFailureCapability {
    /// Complete ordered array of all closed [`EntropyPostAdmissionFailureCapability`] variants.
    pub const ALL: [Self; 1] = [Self::MayFailPreEffectOrRefuseReceipt];
}

impl EntropyDeclarationOrigin {
    /// Complete ordered array of all closed [`EntropyDeclarationOrigin`] variants.
    pub const ALL: [Self; 1] = [Self::Static];
}
