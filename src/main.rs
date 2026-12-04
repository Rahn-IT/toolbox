#![windows_subsystem = "windows"]

use iced::{Font, alignment::Vertical};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    use tab_manager::TabManager;

    #[cfg(windows)]
    match windows_admin::relaunch_if_needed() {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(error) => eprintln!("Could not restart as administrator: {error}"),
    }

    install_tls_provider();
    dns::start_worker()?;

    let result = iced::application(TabManager::default, TabManager::update, TabManager::view)
        .title("Rahn-IT Toolbox")
        .window(iced::window::Settings {
            size: (1400.0, 850.0).into(),
            min_size: Some((1150.0, 700.0).into()),
            exit_on_close_request: false,
            ..Default::default()
        })
        .subscription(TabManager::subscription)
        .run();
    dns::shutdown_worker();
    result?;
    Ok(())
}

fn install_tls_provider() {
    // Reqwest uses the same ring provider as our other rustls clients.
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
}

pub mod action;
pub mod analyse_connection;
mod arp;
pub mod connection_monitoring;
mod dns;
pub mod dns_cache;
pub mod email_autoconfiguration;
pub mod email_security;
pub mod eml;
pub mod encoder;
mod loading;
pub mod mailbox_scanner;
pub mod network_scanner;
pub mod spelling_alphabet;
pub mod tcp_statistics;
#[cfg(windows)]
mod windows_network;
pub use network_scanner::device_scan;
pub mod nut;
pub mod path_length_checker;
#[cfg(windows)]
pub mod quick_install;
#[cfg(windows)]
pub mod quick_tools;
pub mod search;
pub mod tab_manager;
pub mod wake_on_lan;
#[cfg(windows)]
mod windows_admin;

/// State for a module in the redesigned interface.
pub enum Module {
    Search(String),
    #[cfg(windows)]
    QuickInstall(quick_install::QuickInstall),
    #[cfg(windows)]
    QuickTool(quick_tools::State),
    #[cfg(windows)]
    OutlookMaximumMailSize(quick_tools::outlook_maximum_mail_size::State),
    Encoder(encoder::Encoder),
    SpellingAlphabet(spelling_alphabet::State),
    AnalyseConnection(analyse_connection::State),
    ConnectionMonitoring(connection_monitoring::State),
    EmailAutoconfiguration(email_autoconfiguration::State),
    EmailSecurity(email_security::State),
    DnsCache(dns_cache::State),
    PathLengthChecker(path_length_checker::PathLengthChecker),
    Nut(nut::Nut),
    WakeOnLan(wake_on_lan::State),
    NetworkDevices(network_scanner::State),
    DeviceScan(device_scan::State),
    MailboxScanner(mailbox_scanner::App),
}

pub type OpenedModule = (Module, iced::Task<tab_manager::TabMessage>);

fn rounded_input_style(
    theme: &iced::Theme,
    status: iced::widget::text_input::Status,
) -> iced::widget::text_input::Style {
    let mut style = iced::widget::text_input::default(theme, status);
    style.background = theme.extended_palette().background.weak.color.into();
    style.border.radius = 14.0.into();
    style
}

#[derive(Clone, Debug)]
pub enum Link {
    Rust,
    Iced,
    RahnIT,
}

impl Link {
    fn open(self) {
        let _ = open::that_in_background(match self {
            Self::Rust => "https://rust-lang.org",
            Self::Iced => "https://iced.rs",
            Self::RahnIT => "https://it-rahn.de",
        });
    }
}

const FONT_SIZE: f32 = 14.0;

fn footer<'a>() -> iced::Element<'a, Link> {
    use iced::widget::*;
    let text = |content| text(content).font(Font::MONOSPACE).size(FONT_SIZE);

    let link = |button: button::Button<'static, Link>, link| {
        button.on_press(link).padding(0).style(button::text)
    };

    let rust = link(
        button(text("🦀 Rust").shaping(text::Shaping::Advanced)),
        Link::Rust,
    );

    let iced = link(button(iced(FONT_SIZE)), Link::Iced);

    let rahn_it = link(button(text("Rahn-IT")), Link::RahnIT);

    row![
        text("Made with"),
        rust,
        text("and"),
        iced,
        space::horizontal(),
        text("Created by"),
        rahn_it,
    ]
    .height(15)
    .spacing(7)
    .align_y(Vertical::Center)
    .into()
}
