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

struct PlotSample {
    x: f64,
    rx: f64,
    tx: f64,
    gap_before: bool,
}

fn plot_samples(series: &etd_app::pro::telemetry::ThroughputSeries) -> Vec<PlotSample> {
    let Some(last) = series.samples.back() else {
        return Vec::new();
    };
    series
        .samples
        .iter()
        .filter_map(|sample| {
            let age = last.at_unix_ms.saturating_sub(sample.at_unix_ms);
            (0..=300_000).contains(&age).then(|| PlotSample {
                x: 1. - age as f64 / 300_000.,
                rx: sample.rx_bytes_per_second,
                tx: sample.tx_bytes_per_second,
                gap_before: sample.gap_before,
            })
        })
        .collect()
}

/// Measured receive/send rates share a numeric time axis. Keep breaks from the
/// bridge: adjacent successful queries on opposite sides of a gap are unrelated.
pub(crate) fn measured_throughput(
    id: &'static str,
    series: &etd_app::pro::telemetry::ThroughputSeries,
    cx: &App,
) -> AnyElement {
    use gpui_kit::{PathBuilder, canvas, point};

    let samples = plot_samples(series);
    let peak = samples
        .iter()
        .fold(0.0_f64, |value, s| value.max(s.rx).max(s.tx));
    let scale = if peak >= 1024. { 1024. } else { 1. };
    let unit = if scale == 1. { "B/s" } else { "KiB/s" };
    let ceiling = throughput_ceiling((peak / scale).ceil() as u64);
    let last = series.samples.back();
    let heading = t!("UI3-detail.data.history");
    let description = last.map_or_else(
        || t!("kit.no_samples").to_owned(),
        |s| {
            t!(
                "UI3-detail.data.rates",
                rx = format!("{:.2} {unit}", s.rx_bytes_per_second / scale),
                tx = format!("{:.2} {unit}", s.tx_bytes_per_second / scale)
            )
        },
    );
    let header = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_4()
        .child(heading)
        .children(
            [
                (t!("kit.received"), cx.theme().chart_1),
                (t!("kit.sent"), cx.theme().chart_2),
            ]
            .into_iter()
            .map(|(label, color)| {
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(div().w(px(16.)).h(px(3.)).bg(color))
                    .child(label)
            }),
        );
    let plot = (!samples.is_empty()).then(|| {
        let canvas = canvas(
            |_, _, _| (),
            move |bounds, _, window, cx| {
                let x = |fraction: f64| {
                    bounds.left()
                        + px(2.)
                        + (bounds.size.width - px(4.)).max(px(0.)) * fraction as f32
                };
                let y = |fraction: f64| {
                    bounds.bottom()
                        - px(2.)
                        - (bounds.size.height - px(4.)).max(px(0.)) * fraction as f32
                };
                let mut grid = PathBuilder::stroke(px(1.));
                for value in 0..=4 {
                    let at = y(f64::from(value) / 4.);
                    grid.move_to(point(x(0.), at));
                    grid.line_to(point(x(1.), at));
                }
                if let Ok(path) = grid.build() {
                    window.paint_path(path, cx.theme().border);
                }
                for (receive, color) in [(true, cx.theme().chart_1), (false, cx.theme().chart_2)] {
                    let mut path = PathBuilder::stroke(px(2.));
                    for (i, s) in samples.iter().enumerate() {
                        let rate = if receive { s.rx } else { s.tx };
                        let p = point(x(s.x), y(rate / scale / ceiling));
                        if i == 0 || s.gap_before {
                            path.move_to(point(p.x - px(1.), p.y));
                        }
                        path.line_to(p);
                    }
                    if let Ok(path) = path.build() {
                        window.paint_path(path, color);
                    }
                }
            },
        )
        .size_full();
        div()
            .flex()
            .flex_col()
            .size_full()
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .justify_between()
                            .text_xs()
                            .child(format!("{ceiling:.0} {unit}"))
                            .child("0"),
                    )
                    .child(div().flex_1().min_w_0().child(canvas)),
            )
            .child(
                div()
                    .flex()
                    .justify_between()
                    .text_xs()
                    .child(t!("UI3-detail.data.five_minutes_ago"))
                    .child(t!("UI3-detail.data.latest_sample")),
            )
            .into_any_element()
    });
    card(
        id.into(),
        heading.into(),
        header.into_any_element(),
        description.into(),
        plot,
        cx,
    )
}

/// Each peer has two separate bands on the same scale. Preserve the exact
/// counters for the tooltip, including traffic smaller than a single MiB.
pub(crate) fn measured_peer_traffic(
    id: &'static str,
    peers: &[etd_contract::v1::PeerTraffic],
    cx: &App,
) -> AnyElement {
    #[derive(Clone)]
    struct Band {
        label: SharedString,
        bytes: u64,
        received: bool,
    }
    let peak = peers
        .iter()
        .map(|p| p.rx_bytes.max(p.tx_bytes))
        .max()
        .unwrap_or(0);
    let (scale, unit) = match peak {
        0..1024 => (1., "B"),
        1024..1_048_576 => (1024., "KiB"),
        _ => (1_048_576., "MiB"),
    };
    let bands = peers
        .iter()
        .flat_map(|p| {
            [(true, p.rx_bytes), (false, p.tx_bytes)]
                .into_iter()
                .map(move |(received, bytes)| Band {
                    label: format!(
                        "#{} {}",
                        p.peer_id,
                        if received {
                            t!("kit.received")
                        } else {
                            t!("kit.sent")
                        }
                    )
                    .into(),
                    bytes,
                    received,
                })
        })
        .collect::<Vec<_>>();
    let rx = cx.theme().chart_1;
    let tx = cx.theme().chart_2;
    let heading = t!("UI3-detail.data.peer_chart", unit = unit);
    let plot = (!bands.is_empty()).then(|| {
        BarChart::new(bands)
            .id((ElementId::from(id), "plot"))
            .band(|b| b.label.clone())
            .value(move |b| b.bytes as f64 / scale)
            .fill(move |b, _, _, _| if b.received { rx } else { tx })
            .band_tick_count(8)
            .grid_dashed(false)
            .value_axis(true)
            .tooltip_value(|b, _| t!("UI3-detail.network.bytes", bytes = b.bytes).into())
            .appear(!cx.reduce_motion())
            .into_any_element()
    });
    card(
        id.into(),
        heading.clone().into(),
        div().child(heading.clone()).into_any_element(),
        heading.into(),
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

    #[test]
    fn measured_plot_uses_elapsed_time_and_breaks_at_failed_queries() {
        use etd_app::pro::telemetry::ThroughputSeries;
        use etd_contract::v1::TrafficStats;
        use std::time::{Duration, Instant};

        let start = Instant::now();
        let mut series = ThroughputSeries::default();
        let mut totals = TrafficStats::default();
        series.observe(1, 1000, start, &totals);
        totals.rx_bytes = 25;
        series.observe(1, 3000, start + Duration::from_secs(2), &totals);
        series.gap(start + Duration::from_secs(3));
        series.observe(1, 5000, start + Duration::from_secs(4), &totals);
        totals.tx_bytes = 8;
        series.observe(1, 9000, start + Duration::from_secs(8), &totals);

        let samples = plot_samples(&series);
        assert_eq!(samples.len(), 2);
        assert!((samples[0].x - 0.98).abs() < 1e-8);
        assert_eq!(samples[0].rx, 12.5);
        assert!(!samples[0].gap_before);
        assert_eq!(samples[1].x, 1.);
        assert_eq!(samples[1].tx, 2.);
        assert!(samples[1].gap_before);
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
