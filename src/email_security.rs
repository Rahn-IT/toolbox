use std::net::SocketAddr;

use iced::{
    Element, Length, Task,
    widget::{button, column, container, row, scrollable, text, text_input},
};

use crate::{Module, OpenedModule, analyse_connection::check_view, email_autoconfiguration::input};

mod dmarc;
mod lookup;
#[cfg(test)]
mod tests;

const INPUT_ID: &str = "email-security-host";
const INCLUDE_LIMIT: usize = 10;

struct Include {
    owner: String,
    result: Option<Result<Vec<Value>, Error>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Spf,
    Dmarc,
    Mx,
}

impl Kind {
    const ALL: [Self; 3] = [Self::Spf, Self::Dmarc, Self::Mx];
    fn title(self) -> &'static str {
        match self {
            Self::Spf => "SPF",
            Self::Dmarc => "DMARC",
            Self::Mx => "MX",
        }
    }
    fn owner(self, domain: &str) -> String {
        match self {
            Self::Dmarc => format!("_dmarc.{domain}"),
            _ => domain.to_owned(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Mx { hostname: String, priority: u16 },
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("{0}")]
    Dns(String),
    #[error("Invalid DNS name")]
    Name,
    #[error("CNAME loop or follow-up limit reached")]
    Alias,
    #[error("Record contains invalid text")]
    Text,
    #[error("Sender context required for SPF macros")]
    Context,
    #[error("Include lookup limit reached")]
    IncludeLimit,
}

#[derive(Clone)]
pub enum Message {
    InputEdited(String),
    Check,
    Resolver(u64, Result<SocketAddr, String>),
    Finished(u64, Kind, Result<Vec<Value>, Error>),
    Included(u64, String, Result<Vec<Value>, Error>),
}

#[derive(Default)]
pub struct State {
    input: String,
    domain: Option<String>,
    error: Option<String>,
    run: u64,
    results: [Option<Result<Vec<Value>, Error>>; 3],
    task: Option<iced::task::Handle>,
    server: Option<SocketAddr>,
    includes: Vec<Include>,
    include_tasks: Vec<iced::task::Handle>,
}

impl State {
    pub const TITLE: &'static str = "Email Security (SPF, DMARC)";
    pub fn new() -> OpenedModule {
        (
            Module::EmailSecurity(Self::default()),
            iced::widget::operation::focus(INPUT_ID),
        )
    }
    fn running(&self) -> bool {
        self.domain.is_some()
            && (self.results.iter().any(Option::is_none)
                || self.includes.iter().any(|include| include.result.is_none()))
    }
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::InputEdited(value) if !self.running() => {
                self.input = value;
                self.domain = None;
                self.error = None;
                self.results = Default::default();
                self.run += 1;
                self.task = None;
                self.includes.clear();
                self.include_tasks.clear();
                self.server = None;
            }
            Message::Check if !self.running() => {
                let target = match input::Target::parse(&self.input) {
                    Ok(target) => target,
                    Err(error) => {
                        self.error = Some(error.to_string());
                        return Task::none();
                    }
                };
                self.run += 1;
                self.domain = Some(target.domain().to_owned());
                self.error = None;
                self.results = Default::default();
                self.includes.clear();
                self.include_tasks.clear();
                self.server = None;
                let run = self.run;
                let (task, handle) = Task::perform(
                    async {
                        crate::dns::configured_server()
                            .await?
                            .ok_or_else(|| "No configured DNS server".into())
                    },
                    move |result| Message::Resolver(run, result),
                )
                .abortable();
                self.task = Some(handle.abort_on_drop());
                return task;
            }
            Message::Resolver(run, result) if run == self.run && self.running() => {
                let server = match result {
                    Ok(server) => server,
                    Err(error) => {
                        self.results =
                            std::array::from_fn(|_| Some(Err(Error::Dns(error.clone()))));
                        self.task = None;
                        return Task::none();
                    }
                };
                let Some(domain) = &self.domain else {
                    return Task::none();
                };
                self.server = Some(server);
                let (task, handle) = Task::batch(Kind::ALL.map(|kind| {
                    Task::perform(
                        lookup::records(server, kind.owner(domain), kind),
                        move |result| Message::Finished(run, kind, result),
                    )
                }))
                .abortable();
                self.task = Some(handle.abort_on_drop());
                return task;
            }
            Message::Finished(run, kind, result) if run == self.run && self.domain.is_some() => {
                let includes = if kind == Kind::Spf {
                    result
                        .as_ref()
                        .map_or_else(|_| Task::none(), |values| self.include_checks(values))
                } else {
                    Task::none()
                };
                self.results[kind as usize] = Some(result);
                if !self.running() {
                    self.task = None;
                }
                return includes;
            }
            Message::Included(run, owner, result) if run == self.run => {
                let Some(index) = self
                    .includes
                    .iter()
                    .position(|include| include.owner == owner && include.result.is_none())
                else {
                    return Task::none();
                };
                let task = result
                    .as_ref()
                    .map_or_else(|_| Task::none(), |values| self.include_checks(values));
                self.includes[index].result = Some(result);
                if !self.running() {
                    self.include_tasks.clear();
                    self.task = None;
                }
                return task;
            }
            _ => {}
        }
        Task::none()
    }

    fn include_checks(&mut self, values: &[Value]) -> Task<Message> {
        let Some(server) = self.server else {
            return Task::none();
        };
        let mut tasks = Vec::new();
        for value in values {
            let Value::Text(value) = value else {
                continue;
            };
            for raw in lookup::includes(value) {
                let parsed = if raw.contains('%') {
                    Err(Error::Context)
                } else {
                    lookup::include_domain(raw)
                };
                let owner = parsed
                    .as_ref()
                    .map_or_else(|_| raw.to_ascii_lowercase(), Clone::clone);
                if self.domain.as_ref() == Some(&owner)
                    || self.includes.iter().any(|include| include.owner == owner)
                {
                    continue;
                }
                if self.includes.len() >= INCLUDE_LIMIT {
                    if self.includes.len() == INCLUDE_LIMIT {
                        self.includes.push(Include {
                            owner,
                            result: Some(Err(Error::IncludeLimit)),
                        });
                    }
                    continue;
                }
                if let Err(error) = parsed {
                    self.includes.push(Include {
                        owner,
                        result: Some(Err(error)),
                    });
                    continue;
                }
                self.includes.push(Include {
                    owner: owner.clone(),
                    result: None,
                });
                let run = self.run;
                let (task, handle) = Task::perform(
                    lookup::records(server, owner.clone(), Kind::Spf),
                    move |result| Message::Included(run, owner.clone(), result),
                )
                .abortable();
                self.include_tasks.push(handle.abort_on_drop());
                tasks.push(task);
            }
        }
        Task::batch(tasks)
    }
    pub fn view(&self) -> Element<'_, Message> {
        let editable = !self.running();
        let submit = (editable && !self.input.trim().is_empty()).then_some(Message::Check);
        let form = column![
            column![
                text("Host or email address"),
                text_input("alice@example.com", &self.input)
                    .id(INPUT_ID)
                    .on_input_maybe(editable.then_some(Message::InputEdited))
                    .on_submit_maybe(submit.clone())
                    .padding([12, 16])
                    .style(crate::rounded_input_style)
            ]
            .spacing(6),
            button("Check").on_press_maybe(submit),
            self.error.as_ref().map(text),
        ]
        .spacing(16);
        let mut content = column![
            container(container(form).width(Length::Fill).max_width(680)).center_x(Length::Fill)
        ]
        .spacing(24);
        if let Some(domain) = &self.domain {
            for kind in Kind::ALL {
                let owner = kind.owner(domain);
                let mut checks = Vec::new();
                let sources =
                    std::iter::once((owner.as_str(), &self.results[kind as usize], false)).chain(
                        self.includes
                            .iter()
                            .filter(|_| kind == Kind::Spf)
                            .map(|include| (include.owner.as_str(), &include.result, true)),
                    );
                for (owner, answer, included) in sources {
                    let label = || {
                        column![
                            text(if included {
                                "Include"
                            } else if kind == Kind::Mx {
                                "MX"
                            } else {
                                "TXT"
                            }),
                            text(format!("({owner})")).size(14)
                        ]
                        .spacing(4)
                        .into()
                    };
                    if kind == Kind::Dmarc
                        && let Some(Ok(values)) = answer
                        && !values.is_empty()
                    {
                        for value in values {
                            let Value::Text(value) = value else {
                                continue;
                            };
                            checks.push((
                                label(),
                                Some(
                                    row![
                                        text(value).width(Length::Fill),
                                        check_view::badge("Found", true)
                                    ]
                                    .spacing(8)
                                    .into(),
                                ),
                            ));
                            for (label, description) in dmarc::fields(value) {
                                checks.push((text(label).into(), Some(text(description).into())));
                            }
                        }
                        continue;
                    }
                    let results: Vec<Element<'_, Message>> = match answer {
                        None => vec![check_view::checking()],
                        Some(Err(error)) => vec![
                            row![
                                text(error.to_string()).width(Length::Fill),
                                check_view::badge(
                                    if matches!(
                                        error,
                                        Error::Context | Error::Name | Error::IncludeLimit
                                    ) {
                                        "Lookup Error"
                                    } else {
                                        "DNS Error"
                                    },
                                    false
                                )
                            ]
                            .spacing(12)
                            .into(),
                        ],
                        Some(Ok(values)) if values.is_empty() => vec![
                            row![
                                iced::widget::space::horizontal(),
                                check_view::badge("Not Found", false)
                            ]
                            .into(),
                        ],
                        Some(Ok(values)) => values
                            .iter()
                            .map(|value| match value {
                                Value::Text(value) => {
                                    let mut result =
                                        row![text(value).width(Length::Fill)].spacing(8);
                                    if kind == Kind::Spf {
                                        for warning in lookup::spf_warnings(value) {
                                            result =
                                                result.push(check_view::warning_badge(warning));
                                        }
                                    }
                                    result.push(check_view::badge("Found", true)).into()
                                }
                                Value::Mx { hostname, priority } => row![
                                    text(hostname).width(Length::Fill),
                                    check_view::neutral_badge(format!("Priority {priority}")),
                                    check_view::badge("Found", true)
                                ]
                                .spacing(8)
                                .into(),
                            })
                            .collect(),
                    };
                    checks.extend(results.into_iter().map(|result| (label(), Some(result))));
                }
                if let Some(table) = check_view::table_cells(kind.title(), None, 240.0, checks) {
                    content = content.push(table);
                }
            }
        }
        scrollable(container(content).padding(24).width(Length::Fill))
            .height(Length::Fill)
            .into()
    }
}
