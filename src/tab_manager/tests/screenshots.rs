use std::{fs, path::Path, sync::Arc};

use iced::{Settings, Theme, widget::text_editor};

use super::super::TabManager;
use crate::{
    Module, analyse_connection, dns_cache, encoder, mailbox_scanner, network_scanner, nut,
    path_length_checker, wake_on_lan,
};

#[test]
#[ignore = "Generates README screenshots; run with just screenshots"]
fn generate_readme_screenshots() -> Result<(), Box<dyn std::error::Error>> {
    let mut screens = vec![
        ("search", Module::Search(String::new())),
        (
            "mailbox-scanner",
            Module::MailboxScanner(mailbox_scanner::App::screenshot_fixture()),
        ),
        (
            "path-length-checker",
            Module::PathLengthChecker(path_length_checker::PathLengthChecker::screenshot_fixture()),
        ),
        ("nut-client", Module::Nut(nut::Nut::screenshot_fixture())),
    ];

    let Module::Encoder(mut state) = encoder::Encoder::new(encoder::Encoding::Base64).0 else {
        unreachable!("encoder constructor returns an encoder");
    };
    let _ = state.update(encoder::Message::DecodedChanged(text_editor::Action::Edit(
        text_editor::Edit::Paste(Arc::new("Hello from Rahn-IT Toolbox!".into())),
    )));
    let _ = state.update(encoder::Message::Encode);
    screens.push(("encoder-base64", Module::Encoder(state)));

    // Use fixed state and discard tasks so capturing never accesses the network or ARP cache.
    let mut wake = wake_on_lan::State::default();
    let _ = wake.update(wake_on_lan::Message::MacChanged("02:00:00:00:00:01".into()));
    let _ = wake.update(wake_on_lan::Message::DevicesLoaded(Ok([1, 20, 30, 40, 50]
        .into_iter()
        .map(|host| wake_on_lan::Device {
            ip: [192, 0, 2, host].into(),
            mac: [2, 0, 0, 0, 0, host],
        })
        .collect())));
    let _ = wake.update(wake_on_lan::Message::Sent(Ok(())));
    screens.push(("wake-on-lan", Module::WakeOnLan(wake)));

    screens.push((
        "network-scan",
        Module::NetworkDevices(network_scanner::State::screenshot_fixture()),
    ));

    #[cfg(windows)]
    {
        let Module::QuickInstall(mut install) = crate::quick_install::QuickInstall::new().0 else {
            unreachable!("quick install constructor returns quick install");
        };
        for id in ["firefox", "7zip", "windirstat"] {
            let _ = install.update(crate::quick_install::Message::Toggled(id, true));
        }
        screens.push(("quick-install", Module::QuickInstall(install)));
    }

    render_screens(
        screens
            .into_iter()
            .map(|(name, module)| (name, module, 850.0))
            .chain(connection_screens()),
    )
}

#[test]
#[ignore = "Generates the DNS and connection analyzer screenshots"]
fn generate_connection_screenshots() -> Result<(), Box<dyn std::error::Error>> {
    render_screens(connection_screens())
}

#[test]
#[ignore = "Generates the isolated connection monitoring screenshot"]
fn generate_connection_monitoring_screenshot() -> Result<(), Box<dyn std::error::Error>> {
    render_screens([
        (
            "connection-monitoring",
            Module::ConnectionMonitoring(crate::connection_monitoring::State::screenshot_fixture()),
            850.0,
        ),
        (
            "connection-monitoring-cards",
            Module::ConnectionMonitoring(
                crate::connection_monitoring::State::screenshot_monitoring_fixture(false),
            ),
            850.0,
        ),
    ])?;
    render_screens_sized([
        (
            "connection-monitoring-cards-minimum",
            Module::ConnectionMonitoring(
                crate::connection_monitoring::State::screenshot_monitoring_fixture(false),
            ),
            1150.0,
            700.0,
        ),
        (
            "connection-monitoring-incident",
            Module::ConnectionMonitoring(
                crate::connection_monitoring::State::screenshot_monitoring_fixture(true),
            ),
            1150.,
            700.,
        ),
    ])
}
#[test]
#[ignore = "Generates isolated email discovery and domain approval screenshots"]
fn generate_email_autoconfiguration_screenshots() -> Result<(), Box<dyn std::error::Error>> {
    use crate::email_autoconfiguration::State;
    render_screens([
        (
            "email-autoconfiguration-clients",
            Module::EmailAutoconfiguration(State::screenshot_clients_fixture()),
            1800.0,
        ),
        (
            "email-autoconfiguration-filtered",
            Module::EmailAutoconfiguration(State::screenshot_filtered_fixture()),
            1600.0,
        ),
        (
            "email-autoconfiguration-checking",
            Module::EmailAutoconfiguration(State::screenshot_checking_fixture()),
            1100.0,
        ),
        (
            "email-autoconfiguration",
            Module::EmailAutoconfiguration(State::screenshot_fixture(false)),
            1050.0,
        ),
        (
            "email-autoconfiguration-password-skipped",
            Module::EmailAutoconfiguration(State::screenshot_missing_password_fixture()),
            850.0,
        ),
        (
            "email-autoconfiguration-approval",
            Module::EmailAutoconfiguration(State::screenshot_fixture(true)),
            850.0,
        ),
    ])
}

#[test]
#[ignore = "Generates isolated email security screenshots"]
fn generate_email_security_screenshots() -> Result<(), Box<dyn std::error::Error>> {
    render_screens([
        (
            "email-security",
            Module::EmailSecurity(crate::email_security::State::screenshot_fixture(false)),
            1100.0,
        ),
        (
            "email-security-missing",
            Module::EmailSecurity(crate::email_security::State::screenshot_fixture(true)),
            850.0,
        ),
    ])
}

fn connection_screens() -> [(&'static str, Module, f32); 3] {
    [
        (
            "dns-cache",
            Module::DnsCache(dns_cache::State::screenshot_fixture()),
            520.0,
        ),
        (
            "connection-analyzer-dns",
            Module::AnalyseConnection(analyse_connection::State::screenshot_dns_fixture()),
            1340.0,
        ),
        (
            "connection-analyzer-https",
            Module::AnalyseConnection(analyse_connection::State::screenshot_https_fixture()),
            1330.0,
        ),
    ]
}

fn render_screens(
    screens: impl IntoIterator<Item = (&'static str, Module, f32)>,
) -> Result<(), Box<dyn std::error::Error>> {
    render_screens_sized(
        screens
            .into_iter()
            .map(|(name, module, height)| (name, module, 1400.0, height)),
    )
}

fn render_screens_sized(
    screens: impl IntoIterator<Item = (&'static str, Module, f32, f32)>,
) -> Result<(), Box<dyn std::error::Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = root.join("screenshots");
    let staging = root
        .join("target/readme-screenshots")
        .join(std::process::id().to_string());
    fs::create_dir_all(&output)?;
    fs::create_dir_all(&staging)?;

    for (name, module, width, height) in screens {
        let mut app = TabManager::default();
        app.tabs.insert(0, module);
        let mut simulator =
            iced_test::Simulator::with_size(Settings::default(), (width, height), app.view());

        // iced adds a renderer suffix and only writes missing images. An empty staging
        // directory lets every run regenerate images while keeping published names stable.
        let frame = staging.join(name);
        fs::create_dir_all(&frame)?;
        for entry in fs::read_dir(&frame)? {
            fs::remove_file(entry?.path())?;
        }
        assert!(
            simulator
                .snapshot(&Theme::Dark)?
                .matches_image(frame.join(name))?
        );
        let files = fs::read_dir(&frame)?.collect::<Result<Vec<_>, _>>()?;
        assert_eq!(files.len(), 1, "expected one PNG for {name}");
        let destination = output.join(format!("{name}.png"));
        fs::copy(files[0].path(), &destination)?;
        println!("Generated {}", destination.display());
        fs::remove_dir_all(frame)?;
    }
    fs::remove_dir(staging)?;
    Ok(())
}
