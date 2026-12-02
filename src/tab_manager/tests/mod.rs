mod screenshots;

use super::{Message, TabManager};
use crate::{Module, email_autoconfiguration};

#[test]
fn email_connection_button_opens_a_prefilled_tab_and_preserves_discovery() {
    use super::TabMessage;
    let mut manager = TabManager::default();
    manager.tabs.insert(
        0,
        Module::EmailAutoconfiguration(email_autoconfiguration::State::screenshot_fixture(false)),
    );
    let _ = manager.update(Message::Tab(
        0,
        TabMessage::EmailAutoconfiguration(email_autoconfiguration::Message::AnalyseConnection(
            0, 1,
        )),
    ));
    assert!(matches!(
        manager.tabs.get(&0),
        Some(Module::EmailAutoconfiguration(_))
    ));
    let tab = &manager.tabs[&manager.selected_tab];
    assert_eq!(tab.title(), "mail.example.com:993");
    let Module::AnalyseConnection(state) = tab else {
        panic!("expected analyser");
    };
    let mut ui = iced_test::simulator(state.view());
    assert!(ui.find("mail.example.com").is_ok());
    assert!(ui.find("993").is_ok());
}

#[test]
fn closing_email_discovery_tab_cancels_its_network_work() {
    let state = email_autoconfiguration::State::default();
    let token = state.cancellation_token();
    let mut manager = TabManager::default();
    manager
        .tabs
        .insert(0, Module::EmailAutoconfiguration(state));
    let _ = manager.update(Message::CloseTab(0));
    assert!(token.is_cancelled());
}

#[test]
fn window_exit_cancels_email_discovery_before_exit_task() {
    let state = email_autoconfiguration::State::default();
    let token = state.cancellation_token();
    let mut manager = TabManager::default();
    manager
        .tabs
        .insert(0, Module::EmailAutoconfiguration(state));
    let _ = manager.update(Message::CloseRequested);
    assert!(token.is_cancelled());
}
