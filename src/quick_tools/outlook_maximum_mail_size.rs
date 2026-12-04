//! Set classic Outlook's current-user attachment limit.

use iced::{
    Element, Length, Task,
    widget::{button, column, container, row, text, text_input},
};

use crate::{Module, OpenedModule, action::Action};

const KEY: &str = r"HKCU\Software\Microsoft\Office\16.0\Outlook\Preferences";
const INPUT_ID: &str = "outlook-maximum-mail-size";

pub struct State {
    size: String,
    running: bool,
    closing: bool,
    result: Option<Result<String, String>>,
}

#[derive(Clone, Debug)]
pub enum Message {
    SizeEdited(String),
    Set,
    Finished(Result<String, String>),
}

impl State {
    pub const TITLE: &'static str = "Set Outlook Maximum Mail Size";

    pub fn new() -> OpenedModule {
        (
            Module::OutlookMaximumMailSize(Self {
                size: "20".into(),
                running: false,
                closing: false,
                result: None,
            }),
            iced::widget::operation::focus(INPUT_ID),
        )
    }

    pub fn is_closing(&self) -> bool {
        self.closing
    }

    pub fn close(&mut self) -> Action<Message> {
        if self.running {
            self.closing = true;
            Action::None
        } else {
            Action::Close
        }
    }

    pub fn update(&mut self, message: Message) -> Action<Message> {
        match message {
            Message::SizeEdited(value) if !self.running => {
                self.size = value;
                self.result = None;
            }
            Message::Set if !self.running => {
                let kb = match size_kb(&self.size) {
                    Ok(kb) => kb,
                    Err(error) => {
                        self.result = Some(Err(error));
                        return Action::None;
                    }
                };
                self.running = true;
                self.result = None;
                return Action::Task(Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || set_size(kb))
                            .await
                            .unwrap_or_else(|error| {
                                Err(format!("Could not set mail size: {error}"))
                            })
                    },
                    Message::Finished,
                ));
            }
            Message::Finished(result) => {
                self.running = false;
                self.result = Some(result);
                if self.closing {
                    return Action::Close;
                }
            }
            _ => {}
        }
        Action::None
    }

    pub fn view(&self) -> Element<'_, Message> {
        let input = text_input("20", &self.size).id(INPUT_ID).width(160);
        let input = if self.running {
            input
        } else {
            input.on_input(Message::SizeEdited).on_submit(Message::Set)
        };
        let controls = row![
            text("Size (MB)"),
            input,
            button(text(if self.running { "Setting..." } else { "Set" }))
                .on_press_maybe((!self.running).then_some(Message::Set)),
        ]
        .spacing(12)
        .align_y(iced::Alignment::Center);
        let mut content = column![
            text(Self::TITLE).size(24),
            controls,
            text("Classic Outlook. 0 = unlimited. Restart Outlook after applying."),
        ]
        .spacing(12);
        if let Some(result) = &self.result {
            let message = match result {
                Ok(message) | Err(message) => message,
            };
            content = content.push(text(message).style(move |theme: &iced::Theme| text::Style {
                color: Some(if result.is_ok() {
                    theme.extended_palette().success.base.color
                } else {
                    theme.extended_palette().danger.base.color
                }),
            }));
        }
        container(content).width(Length::Fill).padding(16).into()
    }
}

fn size_kb(input: &str) -> Result<u32, String> {
    input
        .trim()
        .parse::<u32>()
        .ok()
        .and_then(|mb| mb.checked_mul(1024))
        .ok_or_else(|| "Enter a whole number from 0 to 4194303 MB.".into())
}

fn set_size(kb: u32) -> Result<String, String> {
    // This preference applies to classic Outlook's Internet accounts. Server
    // limits and administrator policies still apply.
    super::run_windows_command::run(
        "reg.exe",
        &[
            "add",
            KEY,
            "/v",
            "MaximumAttachmentSize",
            "/t",
            "REG_DWORD",
            "/d",
            &kb.to_string(),
            "/f",
            "/reg:64",
        ],
    )?;
    Ok(if kb == 0 {
        "Outlook attachment limit disabled.".into()
    } else {
        format!("Outlook attachment limit set to {} MB.", kb / 1024)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_mb_to_kb_and_rejects_invalid_or_overflowing_sizes() {
        assert_eq!(size_kb("20").unwrap(), 20480);
        assert_eq!(size_kb(" 50 ").unwrap(), 51200);
        assert_eq!(size_kb("0").unwrap(), 0);
        assert_eq!(size_kb("4194303").unwrap(), 4294966272);
        for invalid in ["", "-1", "1.5", "4194304", "4294967296", "abc"] {
            assert!(size_kb(invalid).is_err());
        }
    }

    #[test]
    fn invalid_input_does_not_start_registry_write() {
        let (Module::OutlookMaximumMailSize(mut state), _) = State::new() else {
            panic!("expected Outlook module")
        };
        let _ = state.update(Message::SizeEdited("invalid".into()));
        assert!(matches!(state.update(Message::Set), Action::None));
        assert!(!state.running);
        assert!(matches!(state.result, Some(Err(_))));
    }
}
