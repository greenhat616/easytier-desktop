//! Hole punching and peer-to-peer connectivity.

use crate::shell::MainView;
use gpui_kit::{AnyElement, Context, IntoElement as _, div};

pub(crate) fn render(_view: &MainView, _cx: &mut Context<MainView>) -> AnyElement {
    div().into_any_element()
}
