use std::collections::VecDeque;

use iced::{
    Color, Element, Length, Theme,
    widget::{column, container, row, scrollable, text},
};
use iced_aksel::{
    Axis, Chart, Measure, Plot, PlotData, PlotPoint, Stroke, axis,
    scale::Linear,
    shape::{Ellipse, Line},
};

use super::State;
use crate::connection_monitoring::Message;

const BLUE: Color = Color::from_rgb(0.35, 0.68, 0.98);
const SEND: Color = Color::from_rgb(0.95, 0.62, 0.22);
const RECEIVE: Color = Color::from_rgb(0.28, 0.8, 0.55);

fn axis(max: f64, position: axis::Position) -> Axis<f64> {
    Axis::new(Linear::new(0.0, max.max(1.0)), position)
        .with_tick_renderer(|ctx| {
            if ctx.tick.level != 0 {
                return axis::TickResult::default();
            }
            axis::TickResult {
                tick_line: Some(ctx.tickline()),
                grid_line: Some(ctx.gridline()),
                label: Some(ctx.label(if ctx.tick.value.abs() >= 1000.0 {
                    format!("{:.1}k", ctx.tick.value / 1000.0)
                } else {
                    format!("{:.1}", ctx.tick.value)
                })),
                ..Default::default()
            }
        })
        .skip_overlapping_labels(8.0)
}

pub(super) fn chart_state() -> iced_aksel::State<&'static str, f64> {
    iced_aksel::State::new()
        .with_axis("x", axis(1.0, axis::Position::Bottom))
        .with_axis("y", axis(1.0, axis::Position::Left))
}

pub(super) fn extend_axes(state: &mut iced_aksel::State<&'static str, f64>, x: f64, y: f64) {
    let maximum = state.axis(&"y").domain().1.max(y * 1.1);
    state.set_axis("x", axis(x, axis::Position::Bottom));
    state.set_axis("y", axis(maximum, axis::Position::Left));
}

impl State {
    pub fn view(&self) -> Element<'_, Message> {
        let mut connections: Vec<_> = self.connections.iter().collect();
        connections.sort_by_key(|(key, _)| (key.local, key.remote));
        let active = connections
            .iter()
            .filter(|(_, monitor)| monitor.active)
            .count();
        let mut cards = column![].spacing(12);
        for (key, monitor) in connections {
            let origin = monitor.events.first().map(|(at, _)| *at);
            let events = monitor
                .events
                .iter()
                .map(|(at, opened)| {
                    format!(
                        "{} +{:.1}s",
                        if *opened { "First seen" } else { "Last seen" },
                        origin.map_or(0.0, |origin| at
                            .saturating_duration_since(origin)
                            .as_secs_f64())
                    )
                })
                .collect::<Vec<_>>()
                .join("  |  ");
            cards = cards.push(
                container(
                    column![
                        row![
                            text(key.local.to_string()).size(18),
                            text(if monitor.active { "Open" } else { "Last seen" })
                                .color(if monitor.active { RECEIVE } else { SEND }),
                        ]
                        .spacing(16),
                        text(events).size(12),
                        row![
                            column![
                                text("RTT (ms)"),
                                chart(&monitor.rtt_state, &monitor.rtt_points)
                            ]
                            .spacing(6)
                            .width(Length::Fill),
                            column![
                                text("Retransmitted segments / interval"),
                                chart(
                                    &monitor.retransmissions_state,
                                    &monitor.retransmissions_points
                                )
                            ]
                            .spacing(6)
                            .width(Length::Fill),
                            column![
                                text("Payload rate (B/s)"),
                                chart(&monitor.traffic_state, &monitor.traffic_points),
                                row![
                                    text("Send (ACKed)").color(SEND),
                                    text("Receive").color(RECEIVE)
                                ]
                                .spacing(12),
                            ]
                            .spacing(6)
                            .width(Length::Fill),
                        ]
                        .spacing(16),
                        text("Elapsed time (s)").size(12),
                    ]
                    .spacing(10),
                )
                .padding(12)
                .width(Length::Fill)
                .style(container::rounded_box),
            );
        }
        if self.connections.is_empty() {
            cards = cards.push(text("Waiting for connections..."));
        }
        scrollable(
            column![
                self.diagnostics
                    .view()
                    .map(move |action| Message::ConnectionUpdate(
                        self.id,
                        super::Message::Diagnostics(action)
                    )),
                text(format!(
                    "{active} open / {} tracked",
                    self.connections.len()
                )),
                cards,
            ]
            .spacing(12),
        )
        .height(Length::Fill)
        .into()
    }
}

fn chart<'a, T: PlotData<f64, Message>>(
    state: &'a iced_aksel::State<&'static str, f64>,
    points: &'a T,
) -> Element<'a, Message> {
    container(
        Chart::new(state)
            .plot_data(points, "x", "y")
            .style(Box::new(|theme| {
                let mut style = iced_aksel::style::default(theme);
                // Upstream spines create their own layer outside the scroll viewport.
                style.axis.spine.width = 0.0.into();
                style
            }))
            .width(Length::Fill)
            .padding(iced::Padding::new(8.0))
            .height(Length::Fixed(135.0)),
    )
    .clip(true)
    .into()
}

fn draw_line(
    plot: &mut Plot<f64, Message>,
    points: impl Iterator<Item = PlotPoint<f64>>,
    color: Color,
) {
    let mut previous = None;
    for point in points {
        if let Some(previous) = previous {
            plot.render(Line::new(
                previous,
                point,
                Stroke::new(color, Measure::Screen(2.0)),
            ));
        }
        previous = Some(point);
    }
    if let Some(last) = previous {
        plot.render(Ellipse::circle(last, Measure::Screen(2.5)).fill(color));
    }
}

impl PlotData<f64, Message> for VecDeque<PlotPoint<f64>> {
    fn draw(&self, plot: &mut Plot<f64, Message>, _theme: &Theme) {
        draw_line(plot, self.iter().copied(), BLUE);
    }
}

impl PlotData<f64, Message> for VecDeque<(PlotPoint<f64>, PlotPoint<f64>)> {
    fn draw(&self, plot: &mut Plot<f64, Message>, _theme: &Theme) {
        draw_line(plot, self.iter().map(|(sent, _)| *sent), SEND);
        draw_line(plot, self.iter().map(|(_, received)| *received), RECEIVE);
    }
}
