//! Preview the current editor draft without consuming its write-only fields.
use super::{MainView, SecretScope};
use crate::{
    i18n::{host, t},
    kit::{
        layout::{ScrollSize, scroll_handle, scroll_viewer_area},
        theme_transition::{Arrival, arrive},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
};
use etd_app::{
    ApplyDraft, SecretInput, StateStore, UserCommand,
    pro::{
        fields::available_config_capabilities,
        runtime::{
            RuntimeChangeState, RuntimeField, RuntimePreviewState, RuntimePreviewUnavailable,
            runtime_preview_available,
        },
        telemetry::LoadState,
    },
};
use etd_contract::{Desired, InstanceId, capability, v1::ChangeMode};
use gpui_kit::{
    AnyElement, App, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    Styled as _, Window,
    component::{Size, button::ButtonVariant},
    div,
};

/// Only redacted settings are retained by the view. The actor independently binds
/// confirmation to the exact request it validated.
pub(super) struct Review {
    scope: Option<SecretScope>,
    revision: u64,
    epoch: Option<u64>,
    previous: Option<u64>,
    // Only a candidate with no write-only replacements may be retained.
    candidate: Option<Box<ApplyDraft>>,
    eligibility: std::cell::Cell<Option<(u64, u64, bool)>>,
}

fn epoch(store: &StateStore, id: &InstanceId) -> Option<u64> {
    Some(store.instance(id)?.status.as_ref()?.epoch)
}

fn preview_key(state: &RuntimePreviewState) -> (u64, &InstanceId) {
    match state {
        RuntimePreviewState::Loading { id, instance }
        | RuntimePreviewState::Failed { id, instance, .. }
        | RuntimePreviewState::Unavailable { id, instance, .. } => (*id, instance),
        RuntimePreviewState::Ready(p) => (p.id, &p.instance),
    }
}

impl Review {
    fn eligible(
        &self,
        preview: &etd_app::pro::runtime::RuntimePreview,
        model: &crate::UiModel,
    ) -> bool {
        if let Some((generation, key, available)) = self.eligibility.get()
            && generation == model.store_generation
            && key == preview.id
        {
            return available;
        }
        let available = self
            .candidate
            .as_ref()
            .is_some_and(|d| preview.can_confirm(&model.store, d));
        self.eligibility
            .set(Some((model.store_generation, preview.id, available)));
        available
    }
    fn current(&self, store: &StateStore, id: &InstanceId) -> bool {
        self.scope == SecretScope::current(store)
            && self.revision == store.revision
            && self.epoch == epoch(store, id)
    }
    fn state<'a>(&self, store: &'a StateStore, id: &InstanceId) -> Option<&'a RuntimePreviewState> {
        store.runtime_preview.as_ref().filter(|state| {
            let (key, instance) = preview_key(state);
            self.previous != Some(key) && instance == id
        })
    }
}

fn draft(view: &mut MainView, cx: &App) -> Result<ApplyDraft, String> {
    let store = &view.controller.model.read(cx).store;
    let spec = view
        .editor
        .editing_instance
        .as_ref()
        .and_then(|id| store.instance(id))
        .and_then(|e| e.desired.as_ref()?.spec.as_ref());
    view.editor.collect_draft(
        Desired::Unspecified,
        spec,
        store.has_capability(capability::TUN),
        &available_config_capabilities(store),
        cx,
    )
}

impl MainView {
    pub(crate) fn resume_editor_input(&mut self, cx: &mut Context<Self>) {
        if self.editor.live_review.is_some() {
            self.cancel_live_review();
            cx.notify();
        }
    }

    pub(crate) fn cancel_live_review(&mut self) {
        if self.editor.live_review.take().is_some() {
            self.controller
                .try_send_command(UserCommand::CancelRuntimePreview);
        }
    }
}

fn check(view: &mut MainView, w: &mut Window, cx: &mut Context<MainView>) {
    let model = view.controller.model.read(cx);
    let Some(id) = view.editor.editing_instance.as_ref() else {
        return;
    };
    if !view.editor_is_current(w, cx)
        || !view.editor.host_backed
        || !model.can_apply_editor(Some(id))
    {
        return;
    }
    view.editor.reconcile_secret_capabilities(&model.store);
    let Ok(proposed) =
        draft(view, cx).inspect_err(|e| view.editor.validation_error = Some(e.clone()))
    else {
        cx.notify();
        return;
    };
    let model = view.controller.model.read(cx);
    let store = &model.store;
    let review = Review {
        scope: SecretScope::current(store),
        revision: store.revision,
        epoch: epoch(store, &proposed.instance_id),
        previous: store.runtime_preview.as_ref().map(|s| preview_key(s).0),
        candidate: (proposed.secret == SecretInput::Keep
            && proposed.extended_secrets == Default::default())
        .then(|| Box::new(proposed.clone())),
        eligibility: Default::default(),
    };
    if let Err(why) = runtime_preview_available(store, &proposed) {
        if matches!(
            why,
            RuntimePreviewUnavailable::CatalogPending | RuntimePreviewUnavailable::CatalogFailed
        ) && !matches!(store.cores, LoadState::Loading)
        {
            view.controller.try_send_command(UserCommand::LoadCores);
        }
        view.cancel_live_review();
        view.editor.validation_error = Some(unavailable(why).into());
    } else if view
        .controller
        .try_send_command(UserCommand::PreviewRuntime(Box::new(proposed)))
    {
        w.focus(&view.editor.review_focus, cx);
        view.editor.live_review = Some(review);
        view.editor.validation_error = None;
    }
    cx.notify();
}

fn confirm(view: &mut MainView, key: u64, w: &mut Window, cx: &mut Context<MainView>) {
    let id = view.editor.editing_instance.as_ref();
    let model = view.controller.model.read(cx);
    if !view.editor_is_current(w, cx) || !view.editor.host_backed || !model.can_apply_editor(id) {
        return;
    }
    view.editor.reconcile_secret_capabilities(&model.store);
    let proposed = draft(view, cx).ok();
    let store = &view.controller.model.read(cx).store;
    let current = proposed.filter(|d| {
        let Some(review) = &view.editor.live_review else {
            return false;
        };
        let Some(RuntimePreviewState::Ready(preview)) = review.state(store, &d.instance_id) else {
            return false;
        };
        preview.id == key
            && review.current(store, &d.instance_id)
            && review.candidate.as_deref() == Some(d)
            && preview.can_confirm(store, d)
    });
    if let Some(draft) = current {
        if view
            .controller
            .try_send_command(UserCommand::ConfirmRuntime {
                preview: key,
                draft: Box::new(draft),
            })
        {
            view.editor.live_review = None;
            view.editor.validation_error = None;
        }
    } else {
        view.controller
            .try_send_command(UserCommand::CancelRuntimePreview);
        view.editor.live_review = None;
        view.editor.validation_error = Some(t!("CD-ui.stale").into());
    }
    cx.notify();
}

fn unavailable(reason: RuntimePreviewUnavailable) -> &'static str {
    use RuntimePreviewUnavailable::*;
    match reason {
        HostNotReady => t!("CD-ui.host"),
        OlderHost => t!("CD-ui.old"),
        Role => t!("CD-ui.role"),
        HostUnsupported => t!("CD-ui.unavailable"),
        InstanceNotFound => t!("CD-ui.missing"),
        NotRunning => t!("CD-ui.not_running"),
        DraftChangesState => t!("CD-ui.desired"),
        CatalogPending => t!("CD-ui.catalog"),
        CatalogFailed => t!("CD-ui.catalog_failed"),
        CatalogUnavailable => t!("CD-ui.catalog_unavailable"),
        CoreUnsupported => t!("CD-ui.core"),
    }
}
fn message(view: &MainView, review: &Review, id: &InstanceId, cx: &App) -> (String, Option<u64>) {
    let store = &view.controller.model.read(cx).store;
    if !review.current(store, id) {
        return (t!("CD-ui.stale").into(), None);
    }
    let Some(state) = review.state(store, id) else {
        return (t!("CD-ui.checking").into(), None);
    };
    let text = match state {
        RuntimePreviewState::Loading { .. } => t!("CD-ui.checking").into(),
        RuntimePreviewState::Unavailable { reason, .. } => unavailable(*reason).into(),
        RuntimePreviewState::Failed { error, .. } => host::failure(&error.0).summary,
        RuntimePreviewState::Ready(p) => {
            if p.revision != review.revision || p.epoch != review.epoch.unwrap_or(0) {
                return (t!("CD-ui.stale").into(), None);
            }
            if p.mode == ChangeMode::Live
                && p.validated_by_host
                && let Some(field) = p.live_field
            {
                if !review.eligible(p, view.controller.model.read(cx)) {
                    return (t!("CD-ui.stale").into(), None);
                }
                let field = match field {
                    RuntimeField::Hostname => t!("UI3-editor.field.hostname"),
                    RuntimeField::Acl => t!("UI3-editor.field.acl"),
                    RuntimeField::PortForwards => t!("UI3-editor.field.port_forwards"),
                    RuntimeField::PortalDevices => t!("CD-ui.devices"),
                };
                return (t!("CD-ui.preview", field = field), Some(p.id));
            }
            let label = match p.mode {
                ChangeMode::Restart => t!("CD-ui.restart"),
                ChangeMode::NoChange => t!("CD-ui.same"),
                ChangeMode::Stopped => t!("CD-ui.stopped"),
                ChangeMode::DeferredNextEpoch => t!("CD-ui.deferred"),
                _ => t!("CD-ui.unsupported"),
            };
            if p.validated_by_host {
                label.into()
            } else {
                t!("CD-ui.local", mode = label)
            }
        }
    };
    (text, None)
}

fn status(s: &RuntimeChangeState) -> (InfoSeverity, String) {
    use InfoSeverity::*;
    use RuntimeChangeState as S;
    match s {
        S::Submitting => (Informational, t!("CD-ui.submitting").into()),
        S::Accepted(_) => (Informational, t!("CD-ui.accepted").into()),
        S::PendingCheck { error: None, .. } => (Informational, t!("CD-ui.pending").into()),
        S::PendingCheck { error: Some(e), .. } => (
            Warning,
            t!("CD-ui.pending_reason", reason = host::failure(&e.0).summary),
        ),
        S::Applied(_) => (Success, t!("CD-ui.applied").into()),
        S::NeedsReconcile { error, .. } => (
            Warning,
            t!("CD-ui.reconcile", reason = host::error_summary(*error)),
        ),
        S::Superseded(_) => (Informational, t!("CD-ui.superseded").into()),
        S::Unconfirmed(e) => (
            Warning,
            t!("CD-ui.unconfirmed", reason = host::failure(&e.0).summary),
        ),
        S::Failed(e) => (
            Error,
            t!("CD-ui.failed", reason = host::failure(&e.0).summary),
        ),
    }
}

#[inline(never)]
pub(super) fn render(
    view: &MainView,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> Option<AnyElement> {
    let id = view.editor.editing_instance.as_ref()?;
    if !view.editor.host_backed {
        return None;
    }
    let model = view.controller.model.read(cx);
    let writable = model.can_apply_editor(Some(id));
    let store = &model.store;
    let session = store.negotiated.as_ref()?;
    if store.link != etd_app::HostLink::Connected
        || store.sync != etd_app::SyncState::Synced
        || store.unverified_host.is_some()
        || store.session_host_exited
    {
        return None;
    }
    let mut bar = div()
        .track_focus(&view.editor.review_focus)
        .flex()
        .flex_col()
        .px_3()
        .gap_1();
    let mut actions = div().flex().flex_row().flex_wrap().gap_2();
    let draft_id = view.editor.new_draft_id.clone();
    if writable {
        actions = actions.child(action_button(
            "runtime-check",
            t!("CD-ui.check"),
            BtnStyle::new(ButtonVariant::Secondary, Size::Small),
            cx.listener(move |v, _, w, cx| {
                if v.editor.new_draft_id == draft_id {
                    check(v, w, cx)
                }
            }),
        ));
        if let Some(review) = &view.editor.live_review {
            let (text, key) = message(view, review, id, cx);
            bar = bar.child(arrive(
                "runtime-review",
                Arrival::Content,
                FluentInfoBar::new("runtime-preview", InfoSeverity::Informational, text)
                    .status()
                    .render(cx),
            ));
            if let Some(key) = key {
                actions = actions.child(action_button(
                    "runtime-confirm",
                    t!("CD-ui.confirm"),
                    BtnStyle::new(ButtonVariant::Primary, Size::Small),
                    cx.listener(move |v, _, w, cx| confirm(v, key, w, cx)),
                ));
            }
            let draft_id = view.editor.new_draft_id.clone();
            actions = actions.child(action_button(
                "runtime-dismiss",
                t!("CD-ui.close"),
                BtnStyle::new(ButtonVariant::Ghost, Size::Small),
                cx.listener(move |v, _, w, cx| {
                    if v.editor_is_current(w, cx) && v.editor.new_draft_id == draft_id {
                        v.editor.live_review = None;
                        v.controller
                            .try_send_command(UserCommand::CancelRuntimePreview);
                        cx.notify()
                    }
                }),
            ));
        }
    }
    let mut outcomes = div().flex().flex_col().gap_1();
    // The actor clears these requests on HostTarget changes, but reconciles
    // earlier receipts across verified reconnects to that same target.
    for c in store.runtime_changes.values().filter(|c| c.instance == *id) {
        let (severity, mut text) = status(&c.state);
        if c.stream_id != session.stream_id || Some(c.epoch) != epoch(store, id) {
            text = t!("CD-ui.previous", outcome = text);
        }
        outcomes = outcomes.child(
            FluentInfoBar::new(format!("runtime-status-{}", c.request_id.0), severity, text)
                .status()
                .render(cx),
        );
    }
    let outcomes = scroll_viewer_area(
        "runtime-outcomes",
        ScrollSize::Fit(Some(150.)),
        &scroll_handle("runtime-outcomes", window, cx),
        outcomes,
        cx,
    );
    Some(bar.child(outcomes).child(actions).into_any_element())
}
