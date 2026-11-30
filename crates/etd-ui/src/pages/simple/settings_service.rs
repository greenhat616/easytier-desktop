//! Background service and maintenance settings.

use crate::shell::MainView;
use gpui_kit::{AnyElement, Context, IntoElement as _, div};

pub(crate) fn render(_view: &MainView, _cx: &mut Context<MainView>) -> AnyElement {
    div().into_any_element()
}
