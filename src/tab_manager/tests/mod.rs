mod screenshots;

use super::{Message, TabManager};
use crate::{Module, email_autoconfiguration};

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
