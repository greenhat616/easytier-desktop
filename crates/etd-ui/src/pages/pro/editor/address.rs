//! Virtual addressing and local interface options.
use super::{Part, rows, rows_part};
use crate::shell::MainView;
use etd_app::pro::fields::FieldGroup;
use gpui_kit::{AnyElement, Context};
#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::Address, view, cx, |_, _, _| None)
}

/// DHCP and the virtual IPv4 address belong to the editor's basic card.
#[inline(never)]
pub(super) fn render_basic(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows_part(FieldGroup::Address, Part::Basic, view, cx, |_, _, _| None)
}
