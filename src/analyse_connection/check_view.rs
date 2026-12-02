use iced::{
    Alignment, Border, Color, Element, Length, color,
    widget::{column, container, row, rule, text, tooltip},
};

pub(crate) fn badge<'a, Message: 'a>(
    label: impl text::IntoFragment<'a>,
    positive: bool,
) -> Element<'a, Message> {
    let background = if positive {
        color!(0x167344)
    } else {
        color!(0xB32539)
    };
    colored_badge(label, background, Color::WHITE)
}

pub(crate) fn warning_badge<'a, Message: 'a>(
    label: impl text::IntoFragment<'a>,
) -> Element<'a, Message> {
    colored_badge(label, color!(0xF2C94C), color!(0x241A00))
}

pub(crate) fn neutral_badge<'a, Message: 'a>(
    label: impl text::IntoFragment<'a>,
) -> Element<'a, Message> {
    colored_badge(label, color!(0x656B74), Color::WHITE)
}

pub(crate) fn colored_badge<'a, Message: 'a>(
    label: impl text::IntoFragment<'a>,
    background: Color,
    foreground: Color,
) -> Element<'a, Message> {
    container(text(label).size(14).color(foreground))
        .padding([3, 8])
        .style(move |_| container::background(background).border(Border::default().rounded(5.0)))
        .into()
}

pub(super) fn error_badge<'a, Message: 'a>(
    label: &'a str,
    error: impl text::IntoFragment<'a>,
) -> Element<'a, Message> {
    tooltip(
        badge(label, false),
        container(text(error))
            .padding(8)
            .style(container::rounded_box),
        tooltip::Position::Bottom,
    )
    .into()
}

pub(crate) fn checking<'a, Message: 'a>() -> Element<'a, Message> {
    row![crate::loading::spinner(), text("Checking")]
        .align_y(Alignment::Center)
        .spacing(8)
        .into()
}

pub(crate) fn table<'a, Message: 'a>(
    title: &'static str,
    target: Option<String>,
    checks: impl IntoIterator<Item = (&'a str, Option<Element<'a, Message>>)>,
) -> Option<Element<'a, Message>> {
    table_cells(
        title,
        target,
        160.0,
        checks
            .into_iter()
            .map(|(label, result)| (text(label).into(), result)),
    )
}

pub(crate) fn table_cells<'a, Message: 'a>(
    title: impl text::IntoFragment<'a>,
    target: Option<String>,
    check_width: f32,
    checks: impl IntoIterator<Item = (Element<'a, Message>, Option<Element<'a, Message>>)>,
) -> Option<Element<'a, Message>> {
    let mut rows = checks
        .into_iter()
        .filter_map(|(label, result)| {
            Some(
                container(
                    row![
                        container(label).width(check_width),
                        container(result?).width(Length::Fill)
                    ]
                    .spacing(12),
                )
                .width(Length::Fill)
                .padding([10, 12])
                .style(container::rounded_box)
                .into(),
            )
        })
        .peekable();
    rows.peek()?;
    Some(
        column![
            text(title).size(24),
            target.map(|target| text(target).size(14)),
            container(row![text("Check").width(check_width), text("Result")].spacing(12))
                .padding([0, 12]),
            rule::horizontal(1),
            column(rows).spacing(6),
        ]
        .spacing(8)
        .into(),
    )
}
