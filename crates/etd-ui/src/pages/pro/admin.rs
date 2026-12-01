//! Administrative actions shared by the professional system pages.
use crate::{controller::UiController, model::Section};
use gpui_kit::App;

/// Administrative writes use the transport bound to the confirmed host session.
pub(crate) const BOUND_WRITES: bool = true;

pub(crate) fn page_visible(controller: &UiController, section: Section, cx: &App) -> bool {
    controller.pro_page_visible(section, cx)
}

pub(super) fn queue_error(error: async_channel::TrySendError<()>) -> &'static str {
    match error {
        async_channel::TrySendError::Full(()) => crate::i18n::t!("UI3-admin.queue_full"),
        async_channel::TrySendError::Closed(()) => crate::i18n::t!("UI3-admin.queue_closed"),
    }
}
