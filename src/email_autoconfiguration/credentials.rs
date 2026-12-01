use iced::{
    Alignment, Color, Element, Length,
    widget::{button, column, container, opaque, row, scrollable, space, text, text_input},
};

use super::Message;

#[derive(Default)]
pub(super) struct Secret(String);

impl Secret {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn set(&mut self, value: String) {
        self.0 = value;
    }

    pub fn clear(&mut self) {
        self.0 = String::new();
    }
}

pub(super) struct Dialog {
    pub run: u64,
    pub request: u64,
    pub username: String,
    pub url: String,
    pub details: Vec<String>,
}

impl Dialog {
    pub fn view<'a>(&'a self, secret: &'a Secret) -> Element<'a, Message> {
        let destination = reqwest::Url::parse(&self.url).ok();
        let host = destination
            .as_ref()
            .and_then(|url| url.host_str())
            .unwrap_or_default();
        let port = destination
            .as_ref()
            .and_then(reqwest::Url::port_or_known_default)
            .unwrap_or(443);
        let content = column![
            text("Send credentials to this server?").size(24),
            text(format!("Server: {host}:{port}")),
            text(&self.url),
            text(format!("Username: {}", self.username)),
            text("Authentication: HTTP Basic over verified HTTPS"),
            column(self.details.iter().map(|detail| text(detail).into())).spacing(6),
            text("Password (optional)"),
            text_input("Password", secret.as_str())
                .id("email-discovery-approval-password")
                .secure(true)
                .on_input(Message::PasswordEdited)
                .padding([12, 16])
                .style(crate::rounded_input_style),
        ]
        .spacing(12);
        let panel = container(
            column![
                scrollable(content).height(Length::Fill),
                row![
                    button("Cancel").on_press(Message::CloseApproval),
                    space::horizontal(),
                    button("Approve and send").on_press_maybe(
                        (!secret.as_str().is_empty() && !self.username.is_empty())
                            .then_some(Message::Approve(self.run, self.request))
                    ),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            ]
            .spacing(16),
        )
        .max_width(760)
        .max_height(540)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(24)
        .style(|theme: &iced::Theme| {
            container::rounded_box(theme).background(theme.extended_palette().background.base.color)
        });
        opaque(
            container(panel)
                .center(Length::Fill)
                .padding(24)
                .style(|_| container::background(Color::BLACK.scale_alpha(0.55))),
        )
    }
}
