//! Single-run Windows maintenance modules.

pub mod adwcleaner;
pub mod clear_default_extensions;
pub mod outlook_maximum_mail_size;
pub mod restart_print_spooler;
pub mod run_windows_command;
pub mod set_power_config;
pub mod teamviewer_cleanup;
pub mod temp_files;

pub(crate) mod system;

use iced::{
    Element, Length, Task, Theme,
    widget::{button, column, container, scrollable, text},
};

use crate::{Module, OpenedModule, action::Action, tab_manager::TabMessage};

pub struct State {
    title: &'static str,
    status: Status,
}

enum Status {
    Ready {
        description: &'static str,
        button: &'static str,
        run: fn() -> Result<String, String>,
    },
    Running {
        closing: bool,
    },
    Finished(Result<String, String>),
}

#[derive(Clone)]
pub enum Message {
    Run,
    Finished(Result<String, String>),
}

fn start(
    title: &'static str,
    run: impl FnOnce() -> Result<String, String> + Send + 'static,
) -> OpenedModule {
    let state = State {
        title,
        status: Status::Running { closing: false },
    };
    (
        Module::QuickTool(state),
        execute(run).map(TabMessage::QuickTool),
    )
}

fn ready(
    title: &'static str,
    description: &'static str,
    button: &'static str,
    run: fn() -> Result<String, String>,
) -> OpenedModule {
    (
        Module::QuickTool(State {
            title,
            status: Status::Ready {
                description,
                button,
                run,
            },
        }),
        Task::none(),
    )
}

fn execute(run: impl FnOnce() -> Result<String, String> + Send + 'static) -> Task<Message> {
    Task::perform(
        async move {
            tokio::task::spawn_blocking(run)
                .await
                .unwrap_or_else(|error| Err(format!("Tool execution failed: {error}")))
        },
        Message::Finished,
    )
}

impl State {
    pub fn title(&self) -> &'static str {
        self.title
    }

    pub fn is_closing(&self) -> bool {
        matches!(self.status, Status::Running { closing: true })
    }

    pub fn close(&mut self) -> Action<Message> {
        match &mut self.status {
            Status::Running { closing } => {
                *closing = true;
                Action::None
            }
            Status::Ready { .. } | Status::Finished(_) => Action::Close,
        }
    }

    pub fn update(&mut self, message: Message) -> Action<Message> {
        match message {
            Message::Run => {
                if let Status::Ready { run, .. } = self.status {
                    self.status = Status::Running { closing: false };
                    Action::Task(execute(run))
                } else {
                    Action::None
                }
            }
            Message::Finished(result) if self.is_closing() => {
                self.status = Status::Finished(result);
                Action::Close
            }
            Message::Finished(result) => {
                self.status = Status::Finished(result);
                Action::None
            }
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        match &self.status {
            Status::Ready {
                description,
                button: label,
                ..
            } => container(
                column![
                    text(self.title).size(24),
                    text(*description),
                    button(text(*label)).on_press(Message::Run),
                ]
                .spacing(12),
            )
            .width(Length::Fill)
            .padding(16)
            .into(),
            Status::Running { closing } => crate::loading::screen(
                Some(self.title),
                if *closing {
                    "Closing when the operation finishes…"
                } else {
                    "Running…"
                },
            ),
            Status::Finished(result) => {
                let (status, details) = match result {
                    Ok(details) => ("Completed", details),
                    Err(details) => ("Operation failed", details),
                };
                container(
                    column![
                        text(self.title).size(24),
                        text(status).style(move |theme: &Theme| {
                            let palette = theme.extended_palette();
                            text::Style {
                                color: Some(if result.is_ok() {
                                    palette.success.base.color
                                } else {
                                    palette.danger.base.color
                                }),
                            }
                        }),
                        scrollable(text(details)).height(Length::Fill),
                    ]
                    .spacing(12),
                )
                .width(Length::Fill)
                .padding(16)
                .into()
            }
        }
    }
}
