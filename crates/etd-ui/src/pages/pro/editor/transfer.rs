//! Portable TOML transfer. Raw source is moved into a disposable app command,
//! never into an editor entity, preview text, accessibility tree, or log.
use super::{NetworkEditorState, field_label};
use crate::{
    MainView, UiModel,
    controller::UiController,
    i18n::t,
    kit::{
        dialogs::{DialogButtons, DialogResult, content_dialog},
        layout::{ScrollSize, scroll_handle, scroll_viewer_area},
        menus::{BarCommand, command_bar},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
    model::Section,
};
use etd_app::{
    UserCommand,
    pro::{
        fields::{FIELDS, selected_config_core},
        toml_transfer::{
            ExportPreview, ExportState, ImportPreview, ImportState, TOML_MAX_BYTES, TomlFailure,
            TomlField, TomlInput, TomlOperation, TomlUnavailable, toml_available,
        },
    },
};
use etd_contract::{InstanceId, RequestId, Revision, Role};
use gpui_kit::{
    AnyElement, App, ClipboardEntry, ClipboardItem, Context, InteractiveElement as _,
    IntoElement as _, ParentElement as _, PathPromptOptions, Styled as _, Task,
    TestSupportExt as _, Window,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div,
};
use std::{
    fs::File,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    rc::Rc,
};

#[derive(Clone, PartialEq, Eq)]
struct Scope {
    instance: InstanceId,
    revision: Revision,
    generation: u64,
    stream: String,
    role: Role,
    core: String,
    operation: TomlOperation,
}
impl Scope {
    fn capture(view: &MainView, operation: TomlOperation, cx: &App) -> Option<Self> {
        if !view.controller.pro_page_visible(Section::Editor, cx)
            || (operation == TomlOperation::Import && view.editor.has_unsaved_changes(cx))
        {
            return None;
        }
        let model = view.controller.model.read(cx);
        let instance = editor_target(&view.editor, model)?;
        toml_available(&model.store, instance, operation).ok()?;
        let n = model.store.negotiated.as_ref()?;
        Some(Self {
            instance: instance.clone(),
            revision: model.store.revision,
            generation: model.store.connection_generation?,
            stream: n.stream_id.clone(),
            role: n.role,
            core: selected_config_core(&model.store)?.version.clone(),
            operation,
        })
    }

    fn current(&self, view: &MainView, cx: &App) -> bool {
        Self::capture(view, self.operation, cx).as_ref() == Some(self)
    }
}

fn editor_target<'a>(editor: &'a NetworkEditorState, model: &UiModel) -> Option<&'a InstanceId> {
    editor
        .editing_instance
        .as_ref()
        .filter(|id| editor.host_backed && model.selected_instance.as_ref() == Some(*id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Source,
    Waiting,
    Confirming,
    Saved,
}

struct OpenTransfer {
    scope: Scope,
    tag: RequestId,
    controller: UiController,
    phase: Phase,
    busy: bool,
    notice: Option<&'static str>,
    job: Option<Task<()>>,
    cancel_on_drop: bool,
}
impl Drop for OpenTransfer {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.controller
                .try_send_command(match self.scope.operation {
                    TomlOperation::Export => UserCommand::CancelTomlExport,
                    _ => UserCommand::CancelTomlImport,
                });
        }
    }
}

#[derive(Default)]
pub(crate) struct TransferState {
    open: Option<OpenTransfer>,
    submitted: bool,
    notice: Option<&'static str>,
}

impl TransferState {
    pub(crate) fn clear(&mut self) {
        self.open = None;
        self.submitted = false;
        self.notice = None;
    }

    pub(crate) fn take_submitted(&mut self) -> bool {
        std::mem::take(&mut self.submitted)
    }
}

/// Cancel immediately on editor selection, role, revision or connection loss.
/// Submitted commits are ordinary operation handles, not read previews.
pub(crate) fn reconcile(view: &mut MainView, cx: &App) {
    let Some(open) = &view.transfer.open else {
        return;
    };
    let model = view.controller.model.read(cx);
    if open.phase == Phase::Confirming
        && model.store.toml_import_tag.as_ref() == Some(&open.tag)
        && editor_target(&view.editor, model) == Some(&open.scope.instance)
        && view.controller.pro_page_visible(Section::Editor, cx)
        && matches!(&model.store.toml_import, Some(ImportState::Submitted { instance, .. }) if instance == &open.scope.instance)
    {
        if let Some(mut open) = view.transfer.open.take() {
            open.cancel_on_drop = false;
        }
        view.transfer.submitted = true;
    } else if !open.scope.current(view, cx) {
        let same_page = editor_target(&view.editor, model) == Some(&open.scope.instance)
            && view.controller.pro_page_visible(Section::Editor, cx);
        view.transfer.clear();
        if same_page {
            view.transfer.notice = Some(t!("CE-ui.preview_changed"));
        }
    }
}

fn begin(view: &mut MainView, operation: TomlOperation, cx: &mut Context<MainView>) {
    let Some(scope) = Scope::capture(view, operation, cx) else {
        return;
    };
    view.transfer.clear();
    let tag = etd_client::new_request_id();
    let mut phase = Phase::Source;
    let mut notice = None;
    if operation == TomlOperation::Export {
        if view
            .controller
            .try_send_command(UserCommand::ExportTomlTagged {
                instance: scope.instance.clone(),
                tag: tag.clone(),
            })
        {
            phase = Phase::Waiting;
        } else {
            notice = Some(t!("CE-ui.command_unavailable"));
        }
    }
    view.transfer.open = Some(OpenTransfer {
        scope,
        tag,
        controller: view.controller.clone(),
        phase,
        busy: false,
        notice,
        job: None,
        cancel_on_drop: true,
    });
    cx.notify();
}

fn matches_open(view: &MainView, tag: &RequestId, cx: &App) -> bool {
    view.transfer
        .open
        .as_ref()
        .is_some_and(|open| &open.tag == tag && open.scope.current(view, cx))
}

fn source_current(view: &MainView, cx: &App) -> bool {
    view.transfer.open.as_ref().is_some_and(|open| {
        open.scope.operation == TomlOperation::Import
            && open.phase == Phase::Source
            && !open.busy
            && open.scope.current(view, cx)
    })
}

fn submit_input(view: &mut MainView, input: TomlInput, cx: &mut Context<MainView>) {
    if !source_current(view, cx) {
        return;
    }
    let Some(open) = &mut view.transfer.open else {
        return;
    };
    if view
        .controller
        .try_send_command(UserCommand::PreviewTomlImportTagged {
            instance: open.scope.instance.clone(),
            text: input,
            tag: open.tag.clone(),
        })
    {
        open.phase = Phase::Waiting;
        open.notice = None;
    } else {
        open.notice = Some(t!("CE-ui.command_unavailable"));
    }
    cx.notify();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceError {
    Empty,
    TooLarge,
    Multiple,
    InvalidUtf8,
    Read,
}
impl SourceError {
    fn message(self) -> &'static str {
        match self {
            Self::Empty => t!("CE-ui.source_empty"),
            Self::TooLarge => t!("CE-ui.source_too_large"),
            Self::Multiple => t!("CE-ui.source_multiple"),
            Self::InvalidUtf8 => t!("CE-ui.source_invalid_utf8"),
            Self::Read => t!("CE-ui.source_read_failed"),
        }
    }
}

// Consume owned clipboard strings; don't concatenate/read them through
// GPUI's text accessors, which would duplicate the source into UI strings.
fn clipboard_source(item: Option<ClipboardItem>) -> Result<TomlInput, SourceError> {
    let mut value = None;
    let mut multiple = false;
    for entry in item.into_iter().flat_map(ClipboardItem::into_entries) {
        if let ClipboardEntry::String(text) = entry {
            // Clipboard metadata is not a source; clear any owned string
            // rather than allowing it to accompany the import.
            if let Some(metadata) = text.metadata {
                drop(TomlInput::new(metadata));
            }
            let size = text.text.len();
            let input = TomlInput::new(text.text);
            if value.is_some() {
                multiple = true;
            } else {
                value = Some((input, size));
            }
        }
    }
    if multiple {
        return Err(SourceError::Multiple);
    }
    let (input, size) = value.ok_or(SourceError::Empty)?;
    if size == 0 {
        Err(SourceError::Empty)
    } else if size > TOML_MAX_BYTES {
        Err(SourceError::TooLarge)
    } else {
        Ok(input)
    }
}

fn wipe(mut bytes: Vec<u8>) {
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

fn file_source(path: PathBuf) -> Result<TomlInput, SourceError> {
    if !std::fs::metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
        return Err(SourceError::Read);
    }
    let mut file = File::open(path).map_err(|_| SourceError::Read)?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err(SourceError::Read);
    }
    // Allocate once, before any source bytes are initialized. A fixed slice
    // also prevents read_to_end from reallocating at the exact size limit.
    let mut bytes = vec![0; TOML_MAX_BYTES + 1];
    let mut filled = 0;
    while filled < bytes.len() {
        match file.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => {
                wipe(bytes);
                return Err(SourceError::Read);
            }
        }
    }
    if filled > TOML_MAX_BYTES {
        wipe(bytes);
        return Err(SourceError::TooLarge);
    }
    bytes.truncate(filled);
    if bytes.is_empty() {
        return Err(SourceError::Empty);
    }
    match String::from_utf8(bytes) {
        Ok(text) => Ok(TomlInput::new(text)),
        Err(error) => {
            wipe(error.into_bytes());
            Err(SourceError::InvalidUtf8)
        }
    }
}

fn paste(view: &mut MainView, cx: &mut Context<MainView>) {
    if !source_current(view, cx) {
        return;
    }
    match clipboard_source(cx.read_from_clipboard()) {
        Ok(input) => submit_input(view, input, cx),
        Err(error) => {
            if let Some(open) = &mut view.transfer.open {
                open.notice = Some(error.message());
            }
            cx.notify();
        }
    }
}

fn choose_file(view: &mut MainView, cx: &mut Context<MainView>) {
    if !source_current(view, cx) {
        return;
    }
    let Some(open) = &mut view.transfer.open else {
        return;
    };
    let tag = open.tag.clone();
    let picker = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: Some(t!("CE-ui.pick_file").into()),
    });
    open.busy = true;
    open.notice = None;
    open.job = Some(cx.spawn(async move |this, cx| {
        let selection = picker.await;
        let result = match selection {
            Ok(Ok(Some(mut paths))) if paths.len() == 1 => {
                // No source is read after a stale selection.
                if !this
                    .update(cx, |view, cx| matches_open(view, &tag, cx))
                    .unwrap_or(false)
                {
                    return;
                }
                let Some(path) = paths.pop() else {
                    return;
                };
                Some(
                    cx.background_executor()
                        .spawn(async move { file_source(path) })
                        .await,
                )
            }
            Ok(Ok(None)) => None,
            _ => Some(Err(SourceError::Read)),
        };
        let _ = this.update(cx, |view, cx| {
            if !matches_open(view, &tag, cx) {
                return;
            }
            let Some(open) = &mut view.transfer.open else {
                return;
            };
            open.busy = false;
            match result {
                Some(Ok(input)) => submit_input(view, input, cx),
                Some(Err(error)) => {
                    open.notice = Some(error.message());
                    cx.notify();
                }
                None => cx.notify(),
            }
        });
    }));
    cx.notify();
}

fn current_import<'a>(open: &OpenTransfer, model: &'a UiModel) -> Option<&'a ImportPreview> {
    if open.phase != Phase::Waiting || model.store.toml_import_tag.as_ref() != Some(&open.tag) {
        return None;
    }
    match &model.store.toml_import {
        Some(ImportState::Ready(preview))
            if preview.instance == open.scope.instance
                && preview.revision == open.scope.revision =>
        {
            Some(preview)
        }
        _ => None,
    }
}

fn current_export<'a>(open: &OpenTransfer, model: &'a UiModel) -> Option<&'a ExportPreview> {
    if open.phase != Phase::Waiting || model.store.toml_export_tag.as_ref() != Some(&open.tag) {
        return None;
    }
    match &model.store.toml_export {
        Some(ExportState::Ready(preview))
            if preview.instance == open.scope.instance
                && preview.revision == open.scope.revision =>
        {
            Some(preview)
        }
        _ => None,
    }
}

fn confirm_import(view: &mut MainView, displayed_id: u64, cx: &mut Context<MainView>) {
    let Some(open) = &view.transfer.open else {
        return;
    };
    if open.scope.operation != TomlOperation::Import || !open.scope.current(view, cx) {
        return;
    }
    let model = view.controller.model.read(cx);
    let Some(preview) =
        current_import(open, model).filter(|p| p.id == displayed_id && p.can_commit(&model.store))
    else {
        return;
    };
    let id = preview.id;
    if view
        .controller
        .try_send_command(UserCommand::ConfirmTomlImport(id))
    {
        if let Some(open) = &mut view.transfer.open {
            open.phase = Phase::Confirming;
            open.notice = None;
        }
    } else if let Some(open) = &mut view.transfer.open {
        open.notice = Some(t!("CE-ui.command_unavailable"));
    }
    cx.notify();
}

fn create_new(path: &Path) -> Result<File, ErrorKind> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path).map_err(|error| error.kind())
}

fn write_export(mut file: File, bytes: Vec<u8>) -> bool {
    let result = file.write_all(&bytes).and_then(|()| file.sync_all());
    wipe(bytes);
    if result.is_err() {
        // Only modify our open handle, not a path that may have been replaced.
        let _ = file.set_len(0);
        return false;
    }
    true
}

fn save_export(view: &mut MainView, displayed_id: u64, cx: &mut Context<MainView>) {
    let Some(open) = &view.transfer.open else {
        return;
    };
    if open.scope.operation != TomlOperation::Export || open.busy || !open.scope.current(view, cx) {
        return;
    }
    let Some(preview) =
        current_export(open, view.controller.model.read(cx)).filter(|p| p.id == displayed_id)
    else {
        return;
    };
    let id = preview.id;
    let tag = open.tag.clone();
    let Some(directory) = directories::UserDirs::new()
        .map(|dirs| dirs.document_dir().unwrap_or(dirs.home_dir()).to_owned())
        .or_else(|| std::env::current_dir().ok())
    else {
        if let Some(open) = &mut view.transfer.open {
            open.notice = Some(t!("CE-ui.picker_failed"));
        }
        cx.notify();
        return;
    };
    let picker = cx.prompt_for_new_path(&directory, Some("network.toml"));
    let Some(open) = &mut view.transfer.open else {
        return;
    };
    open.busy = true;
    open.notice = None;
    open.job = Some(cx.spawn(async move |this, cx| {
        let path = picker.await;
        let _ = this.update(cx, |view, cx| {
            if !matches_open(view, &tag, cx) {
                return;
            }
            let Some(open) = &view.transfer.open else {
                return;
            };
            let Some(preview) =
                current_export(open, view.controller.model.read(cx)).filter(|p| p.id == id)
            else {
                if let Some(open) = &mut view.transfer.open {
                    open.busy = false;
                }
                cx.notify();
                return;
            };
            let file = match path {
                Ok(Ok(Some(path))) => create_new(&path).map_err(|err| match err {
                    ErrorKind::AlreadyExists => t!("CE-ui.file_exists"),
                    ErrorKind::PermissionDenied => t!("CE-ui.file_permission"),
                    ErrorKind::NotFound => t!("CE-ui.folder_missing"),
                    _ => t!("CE-ui.file_create_failed"),
                }),
                Ok(Ok(None)) => {
                    if let Some(open) = &mut view.transfer.open {
                        open.busy = false;
                    }
                    cx.notify();
                    return;
                }
                _ => Err(t!("CE-ui.picker_failed")),
            };
            match file {
                Err(message) => {
                    if let Some(open) = &mut view.transfer.open {
                        open.busy = false;
                        open.notice = Some(message);
                    }
                }
                Ok(file) => {
                    // The reviewed export is already verified secret-free by
                    // the app. Copy only now, after independent file creation.
                    let bytes = preview.text().as_bytes().to_vec();
                    let writer = cx
                        .background_executor()
                        .spawn(async move { write_export(file, bytes) });
                    cx.spawn(async move |this, cx| {
                        let success = writer.await;
                        let _ = this.update(cx, |view, cx| {
                            if !matches_open(view, &tag, cx) {
                                return;
                            }
                            let still_presented = view
                                .transfer
                                .open
                                .as_ref()
                                .and_then(|open| {
                                    current_export(open, view.controller.model.read(cx))
                                })
                                .is_some_and(|preview| preview.id == id);
                            if !still_presented {
                                if let Some(open) = &mut view.transfer.open {
                                    open.busy = false;
                                    open.notice = Some(t!("CE-ui.preview_changed"));
                                }
                                cx.notify();
                                return;
                            }
                            let Some(open) = &mut view.transfer.open else {
                                return;
                            };
                            open.busy = false;
                            if success {
                                open.phase = Phase::Saved;
                                open.cancel_on_drop = false;
                                view.controller
                                    .try_send_command(UserCommand::CancelTomlExport);
                                open.notice = None;
                            } else {
                                open.notice = Some(t!("CE-ui.file_write_failed"));
                            }
                            cx.notify();
                        });
                    })
                    .detach();
                }
            }
            cx.notify();
        });
    }));
    cx.notify();
}

pub(crate) fn unavailable(reason: TomlUnavailable) -> &'static str {
    use TomlUnavailable as R;
    match reason {
        R::HostNotReady => t!("CE-ui.host_refreshing"),
        R::OlderHost => t!("CE-ui.older_service"),
        R::Role => t!("CE-ui.transfer_permission"),
        R::HostUnsupported => t!("CE-ui.service_unsupported"),
        R::InstanceNotFound => t!("CE-ui.existing_network"),
        R::CatalogPending => t!("CE-ui.catalog_pending"),
        R::CatalogFailed => t!("CE-ui.catalog_failed"),
        R::CatalogUnavailable => t!("CE-ui.catalog_unavailable"),
        R::CoreUnsupported => t!("CE-ui.kernel_unsupported"),
        R::NotStopped => t!("CE-ui.import_stop"),
        R::PreviewChanged => t!("CE-ui.preview_changed"),
        R::StructuredProxy => t!("CE-ui.structured_proxy"),
    }
}

fn registry_label(id: &str) -> &'static str {
    FIELDS
        .iter()
        .find(|row| row.id == id)
        .map(field_label)
        .unwrap_or(t!("CE-ui.other_setting"))
}

fn field(field: TomlField) -> &'static str {
    registry_label(match field {
        TomlField::Hostname => "hostname",
        TomlField::Ipv4 => "ipv4_cidr",
        TomlField::Dhcp => "dhcp",
        TomlField::Ipv6 => "ipv6_cidr",
        TomlField::Peers => "peers",
        TomlField::Listeners => "listeners",
        TomlField::ProxyCidrs => "proxy_cidrs",
        TomlField::PortForwards => "port_forwards",
        TomlField::Mtu => "mtu",
        TomlField::DisableRelayData => "disable_relay_data",
        TomlField::PreferPeerRelay => "prefer_peer_relay",
    })
}

fn omitted(path: &str) -> &'static str {
    match path {
        "acl.declares" => return t!("CE-ui.omitted_auth_groups"),
        "dns" => return t!("CE-ui.omitted_dns"),
        "console_log_level" => return t!("CE-ui.omitted_console_level"),
        "flags" => return t!("CE-ui.omitted_flags"),
        _ => {}
    }
    registry_label(match path {
        "network_secret_set" => "network_secret",
        "ipv4" => "ipv4_cidr",
        "ipv6" => "ipv6_cidr",
        "peer" => "peers",
        "proxy_network" => "proxy_cidrs",
        "port_forward" => "port_forwards",
        other => other.strip_prefix("flags.").unwrap_or(other),
    })
}

fn failure(error: &TomlFailure) -> String {
    match error {
        TomlFailure::TooLarge => t!("CE-ui.source_too_large").into(),
        TomlFailure::InvalidResponse => t!("CE-ui.invalid_response").into(),
        TomlFailure::UnsupportedAddress { field: which, row } => t!(
            "CE-ui.unsupported_address",
            field = field(*which),
            row = row
        ),
        TomlFailure::InvalidMtu => t!("CE-ui.invalid_mtu").into(),
        TomlFailure::RejectedLocation {
            field: Some(which),
            row: Some(row),
        } => t!("CE-ui.rejected_field_row", field = field(*which), row = row),
        TomlFailure::RejectedLocation {
            field: Some(which),
            row: None,
        } => t!("CE-ui.rejected_field", field = field(*which)),
        TomlFailure::RejectedLocation {
            field: None,
            row: Some(row),
        } => t!("CE-ui.rejected_row", row = row),
        TomlFailure::RejectedLocation {
            field: None,
            row: None,
        } => t!("CE-ui.import_rejected").into(),
        TomlFailure::Request(error) => crate::i18n::host::failure(error).summary,
    }
}

fn availability(view: &MainView, op: TomlOperation, cx: &App) -> Result<(), TomlUnavailable> {
    let model = view.controller.model.read(cx);
    let id = editor_target(&view.editor, model).ok_or(TomlUnavailable::InstanceNotFound)?;
    toml_available(&model.store, id, op)
}

#[inline(never)]
pub(super) fn toolbar(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let import = availability(view, TomlOperation::Import, cx);
    let export = availability(view, TomlOperation::Export, cx);
    let unsaved = import.is_ok() && view.editor.has_unsaved_changes(cx);
    let mut bar = div()
        .id("editor-toml-toolbar")
        .test_support()
        .flex()
        .flex_col()
        .gap_1()
        .px_5()
        .py_2()
        .child(command_bar(
            "editor-toml-commands",
            vec![
                BarCommand::Button {
                    id: "editor-toml-import".into(),
                    label: t!("CE-ui.import").into(),
                    icon: "fluent/arrow-download.svg",
                    toggled: None,
                    disabled: import.is_err() || unsaved,
                    on_click: Rc::new(
                        cx.listener(|view, _, _, cx| begin(view, TomlOperation::Import, cx)),
                    ),
                },
                BarCommand::Button {
                    id: "editor-toml-export".into(),
                    label: t!("CE-ui.export").into(),
                    icon: "fluent/arrow-upload.svg",
                    toggled: None,
                    disabled: export.is_err(),
                    on_click: Rc::new(
                        cx.listener(|view, _, _, cx| begin(view, TomlOperation::Export, cx)),
                    ),
                },
            ],
            None,
            true,
            cx,
        ));
    for (id, label, reason) in [
        (
            "editor-toml-import-locked",
            t!("CE-ui.import"),
            import.err(),
        ),
        (
            "editor-toml-export-locked",
            t!("CE-ui.export"),
            export.err(),
        ),
    ] {
        if let Some(reason) = reason {
            bar = bar.child(info(
                id,
                format!("{label}: {}", unavailable(reason)),
                InfoSeverity::Informational,
                cx,
            ));
        }
    }
    if unsaved {
        bar = bar.child(info(
            "editor-toml-unsaved",
            t!("CE-ui.save_or_discard"),
            InfoSeverity::Informational,
            cx,
        ));
    }
    if matches!(import, Err(TomlUnavailable::CatalogFailed))
        || matches!(export, Err(TomlUnavailable::CatalogFailed))
    {
        bar = bar.child(action_button(
            "toml-retry-capabilities",
            t!("CE-ui.retry"),
            BtnStyle::new(ButtonVariant::Secondary, Size::Small),
            cx.listener(|view, _, _, cx| {
                if view.controller.pro_page_visible(Section::Editor, cx) {
                    view.controller.refresh_admin_page(Section::Editor, cx);
                }
            }),
        ));
    }
    if let Some(message) = view.transfer.notice {
        bar = bar.child(info(
            "editor-toml-notice",
            message,
            InfoSeverity::Warning,
            cx,
        ));
    }
    bar.into_any_element()
}

fn info(
    id: &'static str,
    message: impl Into<gpui_kit::SharedString>,
    severity: InfoSeverity,
    cx: &App,
) -> AnyElement {
    FluentInfoBar::new(id, severity, message)
        .status()
        .render(cx)
}

#[inline(never)]
fn import_body(
    view: &MainView,
    open: &OpenTransfer,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> (AnyElement, Option<u64>) {
    let fields_scroll = scroll_handle("toml-import-fields", window, cx);
    let model = view.controller.model.read(cx);
    if open.phase == Phase::Source {
        return (
            div()
                .flex()
                .flex_col()
                .gap_3()
                .child(t!("CE-ui.source_hidden"))
                .child(t!("CE-ui.import_saved_only"))
                .child(action_button(
                    "toml-paste",
                    t!("CE-ui.paste"),
                    BtnStyle::new(ButtonVariant::Primary, Size::Small).disabled(open.busy),
                    cx.listener(|view, _, _, cx| paste(view, cx)),
                ))
                .child(action_button(
                    "toml-pick-file",
                    t!("CE-ui.pick_file"),
                    BtnStyle::new(ButtonVariant::Secondary, Size::Small).disabled(open.busy),
                    cx.listener(|view, _, _, cx| choose_file(view, cx)),
                ))
                .into_any_element(),
            None,
        );
    }
    if open.phase == Phase::Confirming {
        if model.store.toml_import_tag.as_ref() == Some(&open.tag)
            && let Some(ImportState::Unavailable(reason)) = model.store.toml_import.as_ref()
        {
            return (
                info(
                    "toml-import-failure",
                    unavailable(*reason),
                    InfoSeverity::Warning,
                    cx,
                ),
                None,
            );
        }
        return (
            info(
                "toml-import-loading",
                t!("CE-ui.submitting"),
                InfoSeverity::Informational,
                cx,
            ),
            None,
        );
    }
    if let Some(preview) = current_import(open, model) {
        let availability = preview.commit_availability(&model.store);
        let mut body = div()
            .id("toml-import-preview")
            .test_support()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().font_semibold().child(t!("CE-ui.changed_fields")))
            .child(t!("CE-ui.import_review"));
        if preview.changed.is_empty() {
            body = body.child(t!("CE-ui.no_changes"));
        } else {
            body = body.child(scroll_viewer_area(
                "toml-import-fields",
                ScrollSize::Fit(Some(220.)),
                &fields_scroll,
                div().children(preview.changed.iter().enumerate().map(|(i, which)| {
                    div()
                        .id(format!("toml-change-{i}"))
                        .test_support()
                        .py_1()
                        .child(field(*which))
                })),
                cx,
            ));
        }
        if let Err(reason) = availability {
            body = body.child(info(
                "toml-commit-locked",
                unavailable(reason),
                InfoSeverity::Warning,
                cx,
            ));
        }
        return (
            body.into_any_element(),
            availability.is_ok().then_some(preview.id),
        );
    }
    let state = model
        .store
        .toml_import
        .as_ref()
        .filter(|_| model.store.toml_import_tag.as_ref() == Some(&open.tag));
    let body = match state {
        Some(ImportState::Failed(error)) => info(
            "toml-import-failure",
            failure(error),
            InfoSeverity::Error,
            cx,
        ),
        Some(ImportState::Unavailable(reason)) => info(
            "toml-import-failure",
            unavailable(*reason),
            InfoSeverity::Warning,
            cx,
        ),
        _ => info(
            "toml-import-loading",
            t!("CE-ui.preview_loading"),
            InfoSeverity::Informational,
            cx,
        ),
    };
    (body, None)
}

const DISPLAY_BYTES: usize = 16 * 1024;
fn display_text(text: &str) -> (&str, bool) {
    if text.len() <= DISPLAY_BYTES {
        return (text, false);
    }
    let mut end = DISPLAY_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

#[inline(never)]
fn export_body(
    view: &MainView,
    open: &OpenTransfer,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> (AnyElement, Option<u64>) {
    let text_scroll = scroll_handle("toml-export-text", window, cx);
    let omitted_scroll = scroll_handle("toml-export-omitted", window, cx);
    let model = view.controller.model.read(cx);
    if open.phase == Phase::Saved {
        return (
            info(
                "toml-export-saved",
                t!("CE-ui.export_saved"),
                InfoSeverity::Success,
                cx,
            ),
            None,
        );
    }
    if let Some(preview) = current_export(open, model) {
        let (text, shortened) = display_text(preview.text());
        let mut body = div()
            .id("toml-export-preview")
            .test_support()
            .flex()
            .flex_col()
            .gap_2()
            .child(t!("CE-ui.export_saved_only"))
            .child(
                scroll_viewer_area(
                    "toml-export-text",
                    ScrollSize::Fit(Some(210.)),
                    &text_scroll,
                    div()
                        .p_2()
                        .text_sm()
                        .font_family(cx.theme().mono_font_family.clone())
                        .child(text.to_owned()),
                    cx,
                )
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border),
            );
        if shortened {
            body = body.child(div().text_xs().child(t!("CE-ui.preview_shortened")));
        }
        if !preview.omitted_paths.is_empty() {
            body = body
                .child(div().font_semibold().child(t!("CE-ui.omitted")))
                .child(scroll_viewer_area(
                    "toml-export-omitted",
                    ScrollSize::Fit(Some(110.)),
                    &omitted_scroll,
                    div().children(preview.omitted_paths.iter().enumerate().map(|(i, path)| {
                        div()
                            .id(format!("toml-omitted-{i}"))
                            .test_support()
                            .text_sm()
                            .child(omitted(path))
                    })),
                    cx,
                ));
        }
        return (
            body.child(t!("CE-ui.export_private")).into_any_element(),
            (!open.busy).then_some(preview.id),
        );
    }
    let state = model
        .store
        .toml_export
        .as_ref()
        .filter(|_| model.store.toml_export_tag.as_ref() == Some(&open.tag));
    let body = match state {
        Some(ExportState::Failed(error)) => info(
            "toml-export-failure",
            failure(error),
            InfoSeverity::Error,
            cx,
        ),
        Some(ExportState::Unavailable(reason)) => info(
            "toml-export-failure",
            unavailable(*reason),
            InfoSeverity::Warning,
            cx,
        ),
        _ => info(
            "toml-export-loading",
            t!("CE-ui.preview_loading"),
            InfoSeverity::Informational,
            cx,
        ),
    };
    (body, None)
}

#[inline(never)]
pub(super) fn dialog(
    view: &MainView,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> Option<AnyElement> {
    let open = view.transfer.open.as_ref()?;
    if !open.scope.current(view, cx) {
        return None;
    }
    let tag = open.tag.clone();
    let importing = open.scope.operation == TomlOperation::Import;
    let (body, primary) = if importing {
        import_body(view, open, window, cx)
    } else {
        export_body(view, open, window, cx)
    };
    let body = div()
        .flex()
        .flex_col()
        .gap_2()
        .child(body)
        .children(
            open.notice
                .map(|message| info("toml-local-notice", message, InfoSeverity::Warning, cx)),
        )
        .into_any_element();
    let weak = cx.entity().downgrade();
    Some(content_dialog(
        "toml-transfer",
        true,
        if importing {
            t!("CE-ui.import")
        } else {
            t!("CE-ui.export")
        },
        body,
        DialogButtons {
            primary: primary.map(|_| {
                if importing {
                    t!("CE-ui.confirm_import")
                } else {
                    t!("CE-ui.save_new_file")
                }
            }),
            secondary: None,
            close: t!("control.close"),
            default: DialogResult::None,
        },
        Rc::new(move |result, _, cx| {
            let _ = weak.update(cx, |view, cx| {
                if !matches_open(view, &tag, cx) {
                    return;
                }
                if result == DialogResult::Primary {
                    let Some(displayed_id) = primary else {
                        return;
                    };
                    if importing {
                        confirm_import(view, displayed_id, cx);
                    } else {
                        save_export(view, displayed_id, cx);
                    }
                } else {
                    view.transfer.clear();
                    cx.notify();
                }
            });
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_consumes_only_one_owned_text() {
        let input =
            clipboard_source(Some(ClipboardItem::new_string("public fixture".into()))).unwrap();
        assert_eq!(input, TomlInput::new("public fixture"));
        assert!(matches!(clipboard_source(None), Err(SourceError::Empty)));
    }

    #[test]
    fn file_source_is_bounded_and_utf8_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.toml");
        std::fs::write(&path, b"hostname = 'fixture'").unwrap();
        assert_eq!(
            file_source(path.clone()).unwrap(),
            TomlInput::new("hostname = 'fixture'")
        );
        std::fs::write(&path, [0xff]).unwrap();
        assert!(matches!(
            file_source(path.clone()),
            Err(SourceError::InvalidUtf8)
        ));
        let at_limit = "x".repeat(TOML_MAX_BYTES);
        std::fs::write(&path, &at_limit).unwrap();
        assert_eq!(file_source(path.clone()).unwrap(), TomlInput::new(at_limit));
        std::fs::write(&path, vec![b'x'; TOML_MAX_BYTES + 1]).unwrap();
        assert!(matches!(file_source(path), Err(SourceError::TooLarge)));
    }

    #[test]
    fn omitted_paths_keep_distinct_product_labels() {
        let paths = [
            "proxy_networks",
            "proxy_cidrs",
            "dns",
            "magic_dns_records",
            "console_log_level",
            "flags",
            "acl.declares",
            "acl",
        ];
        let labels = paths.map(omitted);
        assert_eq!(
            labels
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            paths.len()
        );
        assert_eq!(omitted("proxy_networks"), registry_label("proxy_networks"));
    }

    #[test]
    fn typed_import_failures_report_only_safe_field_names_and_one_based_rows() {
        let unsupported = failure(&TomlFailure::UnsupportedAddress {
            field: TomlField::Peers,
            row: 1,
        });
        let rejected = failure(&TomlFailure::RejectedLocation {
            field: Some(TomlField::Listeners),
            row: Some(2),
        });
        let mtu = failure(&TomlFailure::InvalidMtu);
        assert!(unsupported.contains('1'));
        assert!(rejected.contains('2'));
        assert_ne!(unsupported, rejected);
        assert_ne!(mtu, rejected);
    }

    #[test]
    fn export_uses_new_file_and_leaves_existing_file_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("network.toml");
        let sample = b"hostname = 'fixture'\n";
        assert!(write_export(create_new(&path).unwrap(), sample.to_vec()));
        assert!(matches!(create_new(&path), Err(ErrorKind::AlreadyExists)));
        assert_eq!(std::fs::read(&path).unwrap(), sample);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
                0
            );
        }
    }
}
