//! Administrative actions shared by the professional system pages.
use crate::{controller::UiController, model::Section};
use gpui_kit::App;

/// Enabled once the transport binds these destructive writes to the confirmed session.
pub(crate) const BOUND_WRITES: bool = false;

pub(crate) fn page_visible(controller: &UiController, section: Section, cx: &App) -> bool {
    controller.pro_page_visible(section, cx)
}
