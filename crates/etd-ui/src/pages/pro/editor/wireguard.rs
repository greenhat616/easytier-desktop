//! WireGuard portal controls remain locked until the contract supports them.
use super::rows;
use crate::shell::MainView;
use etd_app::pro::fields::FieldGroup;
use gpui_kit::{AnyElement, Context};
#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::WireGuard, view, cx, |_, _, _| None)
}
