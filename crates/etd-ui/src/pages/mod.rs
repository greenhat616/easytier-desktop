pub mod editor;

/// Compatibility path for callers that embed the selected professional network.
pub mod instances {
    pub use super::pro::network::render as render_instances_workspace;
}
pub(crate) mod onboarding;
pub(crate) mod pro;
pub mod reclaim;
pub(crate) mod simple;

/// Entry point for a desktop page or an editor group. Registrations in each
/// page module check this signature without exposing unfinished pages in the UI.
type PageRenderer = fn(
    &crate::shell::MainView,
    &mut gpui_kit::Context<crate::shell::MainView>,
) -> gpui_kit::AnyElement;

const _: PageRenderer = reclaim::render;
