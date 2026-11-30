//! Throughput and per-node traffic charts. Values use binary units throughout.
use crate::{i18n::t, theme};
use gpui_kit::{
    AnyElement, App, ElementId, Hsla, InteractiveElement as _, IntoElement, ParentElement as _,
    Role, SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::{
        ActiveTheme as _,
        chart::{AreaChart, BarChart},
    },
    div, px,
};

#[derive(Clone)]
pub struct ThroughputSample {
    /// A distinct time label for each evenly spaced sample, oldest first.
    pub time: SharedString,
    pub received_kib_s: u64,
    pub sent_kib_s: u64,
}

#[derive(Clone)]
pub struct NodeTraffic {
    pub node: SharedString,
    pub mib: u64,
}

// Four equal intervals keep short rate labels legible, including on an idle network.
fn throughput_ceiling(peak: u64) -> f64 {
    let interval = (peak as f64 / 4.).max(1.);
    let magnitude = 10_f64.powf(interval.log10().floor());
    let step = [1., 2., 5., 10.]
        .into_iter()
        .find(|step| step * magnitude >= interval)
        .unwrap_or(10.);
    4. * step * magnitude
}

fn lines(
    id: ElementId,
    samples: &[ThroughputSample],
    cx: &App,
) -> AreaChart<ThroughputSample, SharedString, f64> {
    // The multi-series plot shares one scale and tooltip. Transparent fills leave the two strokes.
    // A quiet network still has a baseline. A zero-width domain hides the series entirely.
    let peak = samples
        .iter()
        .map(|s| s.received_kib_s.max(s.sent_kib_s))
        .max()
        .unwrap_or(0);
    AreaChart::new(samples.to_vec())
        .id(id)
        .x(|s| s.time.clone())
        .y(|s| s.received_kib_s as f64)
        .stroke(cx.theme().chart_1)
        .fill(cx.theme().chart_1.opacity(0.))
        .linear()
        .name(t!("kit.received"))
        .y(|s| s.sent_kib_s as f64)
        .stroke(cx.theme().chart_2)
        .fill(cx.theme().chart_2.opacity(0.))
        .linear()
        .name(t!("kit.sent"))
        .y_domain(0., throughput_ceiling(peak))
        .y_padding(0., 0.)
        .y_axis(true)
        .x_tick_count(6)
        .grid_dashed(false)
        .tooltip_value(|_, _, v| format!("{v:.0} KiB/s").into())
        .appear(!cx.reduce_motion())
}

fn bars(id: ElementId, data: &[NodeTraffic], cx: &App) -> BarChart<NodeTraffic, SharedString, f64> {
    let color = cx.theme().chart_3;
    BarChart::new(data.to_vec())
        .id(id)
        .band(|d| d.node.clone())
        .value(|d| d.mib as f64)
        .fill(move |_, _, _, _| color)
        .name(t!("kit.traffic"))
        .value_axis(true)
        .grid_dashed(false)
        .corner_radii(px(3.))
        .label(|d| d.mib.to_string())
        .tooltip_value(|_, v| format!("{v:.0} MiB").into())
        .appear(!cx.reduce_motion())
}

fn key(label: &'static str, color: Hsla, value: u64) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap_2()
        .child(div().w(px(18.)).h(px(3.)).bg(color))
        .child(format!("{label}  {value} KiB/s"))
}

fn card(
    id: ElementId,
    heading: SharedString,
    header: AnyElement,
    description: SharedString,
    plot: Option<AnyElement>,
    cx: &App,
) -> AnyElement {
    div()
        .id(id)
        .test_support()
        .role(Role::Figure)
        .aria_label(heading)
        .aria_description(description)
        .flex()
        .flex_col()
        .gap_4()
        .p_4()
        .w_full()
        .min_w_0()
        .bg(theme::card_fill(cx))
        .border_1()
        .border_color(theme::card_stroke(cx))
        .rounded(px(8.))
        .child(header)
        .child(match plot {
            Some(plot) => div().w_full().h(px(240.)).child(plot),
            None => div().text_sm().child(t!("kit.no_samples")),
        })
        .into_any_element()
}

pub fn throughput_chart(
    id: impl Into<ElementId>,
    samples: &[ThroughputSample],
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let mut header = div()
        .flex()
        .items_center()
        .gap_4()
        .flex_wrap()
        .child(t!("kit.throughput_units"));
    if let Some(last) = samples.last() {
        header = header
            .child(key(
                t!("kit.received"),
                cx.theme().chart_1,
                last.received_kib_s,
            ))
            .child(key(t!("kit.sent"), cx.theme().chart_2, last.sent_kib_s));
    }
    let plot = (!samples.is_empty())
        .then(|| lines((id.clone(), "plot").into(), samples, cx).into_any_element());
    card(
        id,
        t!("kit.throughput_units").into(),
        header.into_any_element(),
        samples.last().map_or_else(
            || t!("kit.no_samples").into(),
            |s| {
                format!(
                    "{} · {} {} KiB/s · {} {} KiB/s",
                    s.time,
                    t!("kit.received"),
                    s.received_kib_s,
                    t!("kit.sent"),
                    s.sent_kib_s
                )
                .into()
            },
        ),
        plot,
        cx,
    )
}

pub fn traffic_chart(id: impl Into<ElementId>, data: &[NodeTraffic], cx: &App) -> AnyElement {
    let id = id.into();
    let plot =
        (!data.is_empty()).then(|| bars((id.clone(), "plot").into(), data, cx).into_any_element());
    card(
        id,
        t!("kit.traffic_units").into(),
        div().child(t!("kit.traffic_units")).into_any_element(),
        if data.is_empty() {
            t!("kit.no_samples").into()
        } else {
            data.iter()
                .map(|d| format!("{} {} MiB", d.node, d.mib))
                .collect::<Vec<_>>()
                .join(", ")
                .into()
        },
        plot,
        cx,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::component::plot::Plot as _;
    #[test]
    fn rate_axis_covers_the_peak_in_four_intervals() {
        assert_eq!(throughput_ceiling(0), 4.);
        assert_eq!(throughput_ceiling(167), 200.);
        assert_eq!(throughput_ceiling(200), 200.);
        assert_eq!(throughput_ceiling(201), 400.);
    }

    #[gpui_kit::test]
    fn chart_appearance_respects_reduced_motion(cx: &mut gpui_kit::TestAppContext) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            crate::theme::install_palette(cx);
            for reduced in [false, true] {
                cx.set_reduce_motion(reduced);
                assert_eq!(
                    lines("line".into(), &[], cx).appear_generation().is_some(),
                    !reduced
                );
                assert_eq!(
                    bars("bar".into(), &[], cx).appear_generation().is_some(),
                    !reduced
                );
            }
        });
    }
}
