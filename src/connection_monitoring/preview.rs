//! Synthetic phase-0 layout fixtures for reviewing the overnight workflow.
use crate::analyse_connection::check_view::{badge, neutral_badge, warning_badge};
use iced::{
    Alignment, Element, Length, Settings, Theme, color,
    widget::{button, column, container, row, rule, space, text},
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Screen {
    Programs,
    Waiting,
    Morning,
    Detail,
    Polling,
    PollingDetail,
}

fn cell(label: &str, width: f32) -> Element<'_, Screen> {
    text(label).width(width).into()
}

fn layout(screen: Screen) -> Element<'static, Screen> {
    let mut body = column![text("Connection monitoring").size(17), rule::horizontal(1)].spacing(14);
    if screen == Screen::Programs {
        body = body.push(text("Programs").size(28)).push(
            row![
                cell("Program", 380.),
                cell("Instances", 150.),
                cell("TCP connections", 160.)
            ]
            .padding([0, 12]),
        );
        for (name, instances, sockets) in [
            ("Web browser", "5", "38"),
            ("Toolbox", "1", "2"),
            ("Accounts Desktop", "1", "0"),
        ] {
            body = body.push(
                button(row![
                    cell(name, 380.),
                    cell(instances, 150.),
                    cell(sockets, 160.)
                ])
                .width(Length::Fill)
                .padding([9, 12])
                .style(button::secondary)
                .on_press(Screen::Waiting),
            );
        }
    } else {
        let waiting = screen == Screen::Waiting;
        let polling = matches!(screen, Screen::Polling | Screen::PollingDetail);
        body = body
            .push(
                row![
                    text("Accounts Desktop").size(28),
                    space::horizontal(),
                    badge("Recording", true)
                ]
                .align_y(Alignment::Center),
            )
            .push(
                row![
                    cell(
                        if waiting {
                            "00:00:02 elapsed"
                        } else {
                            "12:03:36 elapsed"
                        },
                        170.
                    ),
                    cell(
                        if waiting {
                            "0 active sockets"
                        } else {
                            "3 active sockets"
                        },
                        165.
                    ),
                    if polling {
                        warning_badge("Reset capture unavailable")
                    } else {
                        neutral_badge("Reset capture on")
                    },
                    neutral_badge(if waiting {
                        "Awaiting samples"
                    } else {
                        "Sampling active"
                    })
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            );
        if waiting {
            body = body
                .push(rule::horizontal(1))
                .push(text("Waiting for connections").size(22));
        } else {
            let mut strip = row![].spacing(2);
            for slot in 0..48 {
                let c = if slot == 32 && !polling {
                    color!(0xea785c)
                } else if slot == 32 {
                    color!(0xe4c36c)
                } else {
                    color!(0x536478)
                };
                strip = strip.push(
                    container(space::horizontal())
                        .width(Length::FillPortion(1))
                        .height(14)
                        .style(move |_| container::background(c)),
                );
            }
            body = body
                .push(
                    column![
                        text("Overnight activity").size(20),
                        strip,
                        row![
                            text("7 Dec   18:00"),
                            space::horizontal(),
                            text("00:00"),
                            space::horizontal(),
                            text("8 Dec   06:00")
                        ]
                    ]
                    .spacing(8),
                )
                .push(
                    row![
                        text("Events").size(20),
                        space::horizontal(),
                        neutral_badge("All endpoints")
                    ]
                    .align_y(Alignment::Center),
                )
                .push(
                    row![
                        cell("Time", 130.),
                        cell("Event", 240.),
                        cell("Remote endpoint", 260.),
                        cell("Local port", 130.)
                    ]
                    .padding([0, 12]),
                );
            let event = if polling {
                "Last seen"
            } else {
                "Reset received"
            };
            let entry = row![
                cell("02:14:08", 130.),
                container(if polling {
                    neutral_badge(event)
                } else {
                    badge(event, false)
                })
                .width(240.),
                cell("10.1.4.20:1433", 260.),
                cell("51842", 130.),
                text("›")
            ]
            .align_y(Alignment::Center);
            let incident = button(entry)
                .padding([9, 12])
                .width(Length::Fill)
                .style(button::secondary);
            body = body
                .push(if polling {
                    incident.on_press(Screen::PollingDetail)
                } else {
                    incident.on_press(Screen::Detail)
                })
                .push(text("Last seen   284 sockets").size(15));
            if matches!(screen, Screen::Detail | Screen::PollingDetail) {
                body = body
                    .push(rule::horizontal(1))
                    .push(text("10.1.4.20:1433   ·   Local port 51842").size(21))
                    .push(
                        row![
                            neutral_badge("02:13:08 – 02:15:08"),
                            neutral_badge("7 retransmitted segments"),
                            neutral_badge("Peak RTT 84 ms")
                        ]
                        .spacing(10),
                    )
                    .push(text(
                        "02:14:10     First seen      10.1.4.20:1433      Local port 51901",
                    ));
            }
        }
    }
    container(body)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(24)
        .into()
}

#[test]
#[ignore = "Renders the program-monitor design fixtures"]
fn render_overnight_preview() -> Result<(), Box<dyn std::error::Error>> {
    let output = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".claude/map/program-connection-monitor/previews");
    std::fs::create_dir_all(&output)?;
    let staging = std::env::temp_dir().join(format!("toolbox-preview-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&staging)?;
    for (name, screen) in [
        ("programs", Screen::Programs),
        ("waiting", Screen::Waiting),
        ("overnight", Screen::Morning),
        ("detail", Screen::Detail),
        ("polling", Screen::Polling),
        ("polling-detail", Screen::PollingDetail),
    ] {
        let mut ui =
            iced_test::Simulator::with_size(Settings::default(), (1150., 700.), layout(screen));
        let frame = staging.join(name);
        std::fs::create_dir(&frame)?;
        assert!(ui.snapshot(&Theme::Dark)?.matches_image(frame.join(name))?);
        let png = std::fs::read_dir(&frame)?.next().unwrap()?.path();
        std::fs::copy(&png, output.join(format!("{name}.png")))?;
        std::fs::remove_file(png)?;
        std::fs::remove_dir(frame)?;
        if let Some((label, next)) = match screen {
            Screen::Programs => Some(("Accounts Desktop", Screen::Waiting)),
            Screen::Morning => Some(("Reset received", Screen::Detail)),
            Screen::Polling => Some(("Last seen", Screen::PollingDetail)),
            _ => None,
        } {
            let _ = ui.click(label)?;
            assert!(ui.into_messages().any(|message| message == next));
        }
    }
    std::fs::remove_dir(staging)?;
    Ok(())
}
