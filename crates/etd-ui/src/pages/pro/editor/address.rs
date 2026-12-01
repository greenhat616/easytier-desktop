//! Virtual addressing and local interface options.
use super::rows;
use crate::shell::MainView;
use etd_app::pro::fields::FieldGroup;
use gpui_kit::{AnyElement, Context};
#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::Address, view, cx, |_, _, _| None)
}
