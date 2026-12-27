//! Unit tests covering inner `entropy-port` selection/requirement and `NamedPipeIpcDeclarationError` for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError, EntropyDrawBounds,
    EntropyDrawBoundsConstructorParams, EntropyDrawFormDescriptor, EntropyIdentifier,
    EntropyRequestFormDescriptor, build_entropy_declaration,
};
use ipc_port::declaration::{
    IpcDeclarationError, MAX_PRESENCE_NONCE_BYTES, MIN_PRESENCE_NONCE_BYTES,
};

use super::{
    NAMED_PIPE_INNER_ENTROPY_IDENTIFIER, NamedPipeInnerEntropyRequirement,
    NamedPipeInnerEntropySelection, NamedPipeInnerEntropySelectionConstructorParams,
    NamedPipeInnerEntropySelectionConstructorParamsOverrides, NamedPipeIpcDeclarationError,
    build_named_pipe_inner_entropy_selection,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

// Covers: XA-02@v2, BRANCH-INNER-ENTROPY-REQUIREMENT-ORDER, BRANCH-INNER-ENTROPY-REQUIREMENT-NOT-REQUIRED, BRANCH-INNER-ENTROPY-REQUIREMENT-REQUIRED
// Contract: NamedPipeInnerEntropyRequirement orders NotRequired ahead of Required sorted by nonce_byte_length, and exposes exact total name, is_required, and selection accessors.
// Arrange: NotRequired and Required selections at 32, 48, and 64 bytes inserted out of order with duplicates into a BTreeSet.
// Act: collect the ordered BTreeSet values and evaluate name, is_required, and selection on NotRequired and Required(48).
// Assert: BTreeSet iteration matches [NotRequired, Required(32), Required(48), Required(64)] and accessors match expected tuples.
#[test]
fn inner_entropy_requirement_order_and_accessors() {
    // Arrange
    let sel_32 = build_named_pipe_inner_entropy_selection(
        NamedPipeInnerEntropySelectionConstructorParamsOverrides {
            nonce_byte_length: Some(32),
        },
    );
    let sel_48 = build_named_pipe_inner_entropy_selection(
        NamedPipeInnerEntropySelectionConstructorParamsOverrides {
            nonce_byte_length: Some(48),
        },
    );
    let sel_64 = build_named_pipe_inner_entropy_selection(
        NamedPipeInnerEntropySelectionConstructorParamsOverrides {
            nonce_byte_length: Some(64),
        },
    );
    let not_req = NamedPipeInnerEntropyRequirement::NotRequired;
    let req_32 = NamedPipeInnerEntropyRequirement::Required(sel_32);
    let req_48 = NamedPipeInnerEntropyRequirement::Required(sel_48);
    let req_64 = NamedPipeInnerEntropyRequirement::Required(sel_64);

    // Act
    let set = BTreeSet::from([req_64, req_32, not_req, req_48, req_32, not_req]);
    let ordered: Vec<NamedPipeInnerEntropyRequirement> = set.into_iter().collect();
    let not_req_tuple = (not_req.name(), not_req.is_required(), not_req.selection());
    let req_48_tuple = (req_48.name(), req_48.is_required(), req_48.selection());

    // Assert
    assert_eq!(ordered, vec![not_req, req_32, req_48, req_64]);
    assert!(not_req < req_32);
    assert!(req_32 < req_48);
    assert!(req_48 < req_64);
    assert_eq!(not_req_tuple, ("not_required", false, None));
    assert_eq!(req_48_tuple, ("required", true, Some(sel_48)));
}

// Covers: XA-02@v2, BRANCH-ENTROPY-SELECTION-NONCE-LENGTH-OUT-OF-RANGE
// Contract: NamedPipeInnerEntropySelection::try_new refuses nonce byte lengths outside 32..=64 fail-closed.
// Arrange: out-of-range nonce byte lengths 0, 31, and 65.
// Act: invoke NamedPipeInnerEntropySelection::try_new for each invalid length.
// Assert: every call returns exact PresenceNonceLengthOutOfRange carrying declared_bytes, min_bytes 32, and max_bytes 64.
#[test]
fn entropy_selection_refuses_out_of_range_nonce_lengths() {
    // Arrange
    let invalid_lengths = [0_usize, 31_usize, 65_usize];

    // Act
    let results: Vec<(
        usize,
        Result<NamedPipeInnerEntropySelection, NamedPipeIpcDeclarationError>,
    )> = invalid_lengths
        .into_iter()
        .map(|declared_bytes| {
            (
                declared_bytes,
                NamedPipeInnerEntropySelection::try_new(
                    NamedPipeInnerEntropySelectionConstructorParams {
                        nonce_byte_length: declared_bytes,
                    },
                ),
            )
        })
        .collect();

    // Assert
    for (declared_bytes, outcome) in results {
        assert_eq!(
            outcome,
            Err(
                NamedPipeIpcDeclarationError::PresenceNonceLengthOutOfRange {
                    declared_bytes,
                    min_bytes: MIN_PRESENCE_NONCE_BYTES,
                    max_bytes: MAX_PRESENCE_NONCE_BYTES,
                }
            )
        );
    }
}

// Covers: XA-02@v2, BRANCH-ENTROPY-SELECTION-VALID, BRANCH-ENTROPY-SELECTION-SCOPE-DECLARATION-VALID, BRANCH-ENTROPY-SELECTION-SCOPE-DECLARATION-EXCEEDS-BOUNDS
// Contract: NamedPipeInnerEntropySelection::try_new admits 32..=64 byte widths, exposes exact least-authority OS entropy descriptors, narrows enclosing EntropyDeclaration without widening, and refuses narrowing beyond upstream draw_bounds.
// Arrange: boundary widths 32 and 64 plus 48, an enclosing [1, 4096] EntropyDeclaration, and a narrower [1, 32] EntropyDeclaration.
// Act: construct selections, inspect all six accessors, scope the enclosing declaration at 48 bytes, and attempt scoping the [1, 32] declaration at 48 bytes.
// Assert: all accessors match exact [n, n] bounds and descriptors, enclosing scope narrows to [48, 48], and narrower declaration fails with exact EntropyDeclaration(HandleScopeExceedsBounds).
#[test]
fn entropy_selection_valid_accessors_and_declaration_scoping() {
    // Arrange
    assert_send_sync_static::<NamedPipeInnerEntropySelection>();
    let enclosing_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let narrow_decl = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(32),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let expected_narrow_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: 1,
        max_draw_byte_length: 32,
    })
    .expect("valid [1, 32] draw bounds");

    // Act
    let sel_32 =
        NamedPipeInnerEntropySelection::try_new(NamedPipeInnerEntropySelectionConstructorParams {
            nonce_byte_length: 32,
        })
        .expect("32-byte nonce selection is valid");
    let sel_48 =
        NamedPipeInnerEntropySelection::try_new(NamedPipeInnerEntropySelectionConstructorParams {
            nonce_byte_length: 48,
        })
        .expect("48-byte nonce selection is valid");
    let sel_64 =
        NamedPipeInnerEntropySelection::try_new(NamedPipeInnerEntropySelectionConstructorParams {
            nonce_byte_length: 64,
        })
        .expect("64-byte nonce selection is valid");
    let scoped_ok = sel_48
        .scope_entropy_declaration(&enclosing_decl)
        .expect("enclosing [1, 4096] declaration admits [48, 48] handle scope");
    let scoped_err = sel_48.scope_entropy_declaration(&narrow_decl);

    // Assert
    for (sel, expected_len) in [(sel_32, 32_usize), (sel_48, 48_usize), (sel_64, 64_usize)] {
        let exact_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: expected_len,
            max_draw_byte_length: expected_len,
        })
        .expect("valid exact draw bounds");
        assert_eq!(sel.entropy_member_id(), NAMED_PIPE_INNER_ENTROPY_IDENTIFIER);
        assert_eq!(sel.entropy_member_id(), EntropyIdentifier::Os);
        assert_eq!(sel.nonce_byte_length(), expected_len);
        assert_eq!(sel.draw_bounds(), exact_bounds);
        assert_eq!(sel.handle_scope().allowed_draw_bounds(), exact_bounds);
        assert_eq!(
            sel.request_form(),
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: expected_len,
            }
        );
        assert_eq!(
            sel.draw_form(),
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: expected_len,
            }
        );
    }
    assert_eq!(scoped_ok.draw_bounds(), sel_48.draw_bounds());
    assert_eq!(
        scoped_err,
        Err(NamedPipeIpcDeclarationError::EntropyDeclaration(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: expected_narrow_bounds,
                requested_bounds: sel_48.draw_bounds(),
            }
        ))
    );
    let err_value = scoped_err.expect_err("narrow declaration must refuse widening");
    let inner = err_value
        .source()
        .and_then(|src| src.downcast_ref::<EntropyDeclarationError>());
    assert_eq!(
        inner,
        Some(&EntropyDeclarationError::HandleScopeExceedsBounds {
            allowed_bounds: expected_narrow_bounds,
            requested_bounds: sel_48.draw_bounds(),
        })
    );
}

// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-DECL-ERROR-DISPLAY-AND-SOURCE
// Contract: NamedPipeIpcDeclarationError renders secret-free Display messages for every closed variant and exposes inner IpcDeclarationError / EntropyDeclarationError via Error::source (returning None for PresenceNonceLengthOutOfRange).
// Arrange: one instance of each of the three closed NamedPipeIpcDeclarationError variants.
// Act: format each variant via Display and inspect Error::source() with typed downcasting.
// Assert: PresenceNonceLengthOutOfRange renders bounds with source None, while IpcDeclaration and EntropyDeclaration include inner Display and downcast cleanly via source().
#[test]
fn declaration_error_display_and_source() {
    // Arrange
    assert_send_sync_static::<NamedPipeIpcDeclarationError>();
    let range_err = NamedPipeIpcDeclarationError::PresenceNonceLengthOutOfRange {
        declared_bytes: 16,
        min_bytes: MIN_PRESENCE_NONCE_BYTES,
        max_bytes: MAX_PRESENCE_NONCE_BYTES,
    };
    let ipc_inner = IpcDeclarationError::IrreversibleEffectForbiddenOnIpc;
    let ipc_err = NamedPipeIpcDeclarationError::IpcDeclaration(ipc_inner.clone());
    let entropy_inner = EntropyDeclarationError::ZeroMinDrawByteLength;
    let entropy_err = NamedPipeIpcDeclarationError::EntropyDeclaration(entropy_inner);

    // Act
    let range_text = range_err.to_string();
    let ipc_text = ipc_err.to_string();
    let entropy_text = entropy_err.to_string();
    let range_source = range_err.source();
    let ipc_source = ipc_err
        .source()
        .and_then(|src| src.downcast_ref::<IpcDeclarationError>());
    let entropy_source = entropy_err
        .source()
        .and_then(|src| src.downcast_ref::<EntropyDeclarationError>());

    // Assert
    assert!(range_text.contains("16"));
    assert!(range_text.contains("32"));
    assert!(range_text.contains("64"));
    assert!(range_source.is_none());
    assert!(ipc_text.contains(&ipc_inner.to_string()));
    assert_eq!(ipc_source, Some(&ipc_inner));
    assert!(entropy_text.contains(&entropy_inner.to_string()));
    assert_eq!(entropy_source, Some(&entropy_inner));
}
