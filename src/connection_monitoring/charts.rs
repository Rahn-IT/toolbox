use iced::{Color, Element, Length};
use iced_aksel::{
    Axis, Chart, Measure, Plot, PlotData, PlotPoint, Stroke, axis,
    scale::Linear,
    shape::{Ellipse, Line},
};

use super::history::{Frame, History};

type Metric = (Color, fn(&Frame) -> Option<f64>);

mod clip;

fn axis(min: f64, max: f64, position: axis::Position) -> Axis<f64> {
    Axis::new(Linear::new(min, max), position)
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

pub(super) struct Graph {
    axes: iced_aksel::State<&'static str, f64>,
    series: Vec<(Color, Vec<Option<PlotPoint<f64>>>)>,
    revision: u64,
}

impl Graph {
    pub fn new() -> Self {
        let mut axes = iced_aksel::State::new();
        axes.set_axis("time", axis(0.0, 1.0, axis::Position::Bottom));
        axes.set_axis("value", axis(0.0, 1.0, axis::Position::Left));
        Self {
            axes,
            series: Vec::new(),
            revision: 0,
        }
    }

    pub fn update(&mut self, history: &History, metrics: &[Metric]) {
        self.series = metrics
            .iter()
            .map(|(color, metric)| {
                (
                    *color,
                    history
                        .frames
                        .iter()
                        .flat_map(|frame| {
                            frame
                                .break_before
                                .then_some(None)
                                .into_iter()
                                .chain(std::iter::once(
                                    metric(frame).map(|value| PlotPoint::new(frame.elapsed, value)),
                                ))
                        })
                        .collect(),
                )
            })
            .collect();
        let maximum = self
            .series
            .iter()
            .flat_map(|(_, points)| points)
            .flatten()
            .map(|point| point.y)
            .fold(0.0_f64, f64::max);
        let end = history
            .frames
            .back()
            .map_or(1.0, |frame| frame.elapsed.max(1.0));
        self.axes.set_axis(
            "time",
            axis((end - 600.0).max(0.0), end, axis::Position::Bottom),
        );
        self.axes.set_axis(
            "value",
            axis(0.0, (maximum * 1.1).max(1.0), axis::Position::Left),
        );
        self.revision = history.revision;
    }

    pub fn view<Message: Clone + 'static>(&self) -> Element<'_, Message> {
        clip::clip(
            Chart::new(&self.axes)
                .plot_data(self, "time", "value")
                .width(Length::Fill)
                .height(Length::Fixed(145.0))
                .into(),
        )
    }
}

impl<Message: Clone> PlotData<f64, Message> for Graph {
    fn draw(&self, plot: &mut Plot<f64, Message>, _theme: &iced::Theme) {
        for (color, points) in &self.series {
            if let Some(point) = points.last().copied().flatten() {
                plot.render(Ellipse::circle(point, Measure::Screen(2.5)).fill(*color));
            }
            for pair in points.windows(2) {
                if let [Some(a), Some(b)] = pair {
                    plot.render(Line::new(*a, *b, Stroke::new(*color, Measure::Screen(2.0))));
                }
            }
        }
    }

    fn version(&self) -> Option<u64> {
        Some(self.revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn discontinuous_samples_break_the_rtt_line() {
        let start = Instant::now();
        let mut history = History::new(start);
        for index in 0..3 {
            history.push(crate::tcp_statistics::Sample {
                at: start + Duration::from_secs(index),
                rtt: Some(Duration::from_millis(10)),
                retransmitted_segments: None,
                sent_acked: None,
                received: None,
                discontinuous: index == 2,
            });
        }
        let mut graph = Graph::new();
        graph.update(&history, &[(Color::WHITE, |frame| frame.rtt_ms)]);
        assert_eq!(graph.series[0].1.len(), 4);
        assert!(graph.series[0].1[2].is_none());
        assert!(graph.series[0].1[3].is_some());
    }
}
