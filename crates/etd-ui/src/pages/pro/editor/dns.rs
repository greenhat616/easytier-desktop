//! Magic DNS options and locked future records.
use super::rows;
use crate::shell::MainView;
use etd_app::pro::fields::FieldGroup;
use gpui_kit::{AnyElement, Context};
#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::MagicDns, view, cx, |_, _, _| None)
}
