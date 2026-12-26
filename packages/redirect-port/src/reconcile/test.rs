//! Top-level unit test module entry for [`super`] verifying `Send + Sync + 'static` and signature contract bounds.

use super::interface::{
    ReconcileRedirectFn, RedirectReconcileDeps, RedirectReconcileParams, RedirectReconcilePayload,
};
use super::reconcile_redirect;

/// Covers: XA-03@v4, SI-07@v3, IC-06@v4
/// Contract: reconcile_redirect conforms to ReconcileRedirectFn and RedirectReconcileDeps, RedirectReconcileParams, and RedirectReconcilePayload satisfy Send + Sync + 'static.
/// Arrange: the reconcile_redirect function item and type-level Send + Sync + 'static assertions.
/// Act: coerce reconcile_redirect to ReconcileRedirectFn and evaluate Send + Sync + 'static bounds.
/// Assert: function pointer coercion and thread-safety bounds hold at compile time.
#[test]
fn reconcile_entrypoint_signature_and_thread_safety_hold() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Act
    let _fn_ptr: ReconcileRedirectFn = reconcile_redirect;

    // Assert
    assert_send_sync_static::<RedirectReconcileDeps>();
    assert_send_sync_static::<RedirectReconcileParams>();
    assert_send_sync_static::<RedirectReconcilePayload>();
} // reconcile_entrypoint_signature_and_thread_safety_hold
