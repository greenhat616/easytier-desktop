//! WinUI ScalarTransition, Vector3Transition and BrushTransition.
//! GPUI keeps the sampled value per channel and snaps to its target under reduced motion.
use gpui_kit::{
    App, Hsla, Rgba, Window,
    base::{Interpolate, Transition, TransitionId, transition},
};
use std::time::Duration;

/// The 300 ms WinUI curve shared by opacity and translation (in logical pixels).
pub fn scalar(id: impl Into<TransitionId>, target: f32, window: &mut Window, cx: &mut App) -> f32 {
    transition(
        id,
        target,
        Transition::new(Duration::from_millis(300))
            .ease(gpui_kit::base::animation::cubic_bezier(0.8, 0., 0.2, 1.)),
        window,
        cx,
    )
}

// BrushTransition blends the RGB channels, including when interrupted halfway.
#[derive(Clone, PartialEq)]
struct Brush(Rgba);

impl Interpolate for Brush {
    fn interpolate(&self, to: &Self, t: f32) -> Self {
        let mix = |a: f32, b: f32| a + (b - a) * t;
        Self(Rgba {
            r: mix(self.0.r, to.0.r),
            g: mix(self.0.g, to.0.g),
            b: mix(self.0.b, to.0.b),
            a: mix(self.0.a, to.0.a),
        })
    }
}

pub fn background(
    id: impl Into<TransitionId>,
    target: Hsla,
    window: &mut Window,
    cx: &mut App,
) -> Hsla {
    transition(
        id,
        Brush(target.to_rgb()),
        Transition::new(Duration::from_millis(150)).ease(|t| t),
        window,
        cx,
    )
    .0
    .into()
}
