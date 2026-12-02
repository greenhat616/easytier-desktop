//! Compare the whole draft to its loaded baseline before a portable import can
//! discard the editor. Only public controls and secret choice metadata enter
//! the comparison; replacement input entities are never read or retained.
use super::NetworkEditorState;
use crate::{
    kit::{date_picker::DatePicker, token_input::TokenInput},
    shell::MainView,
};
use gpui_kit::{
    App, Context, Entity, EntityId, SharedString, Subscription, component::input::InputState,
};
use std::fmt::Debug;

#[derive(Default)]
pub(super) struct DraftScan {
    values: Vec<SharedString>,
    inputs: Vec<Entity<InputState>>,
    tokens: Vec<Entity<TokenInput>>,
    dates: Vec<Entity<DatePicker>>,
}

impl DraftScan {
    pub(super) fn scalar(&mut self, value: impl Debug) {
        // Only flags, choices, counts, dates and public identity metadata.
        self.values.push(format!("{value:?}").into());
    }

    pub(super) fn input(&mut self, entity: &Entity<InputState>, cx: &App) {
        self.values.push(entity.read(cx).value());
        self.inputs.push(entity.clone());
    }

    pub(super) fn tokens(&mut self, entity: &Entity<TokenInput>, cx: &App) {
        let tokens = entity.read(cx);
        self.scalar(tokens.values().len());
        self.values.extend(tokens.values().iter().cloned());
        self.input(tokens.draft_input(), cx);
        self.tokens.push(entity.clone());
    }

    pub(super) fn date(&mut self, entity: &Entity<DatePicker>, cx: &App) {
        self.scalar(entity.read(cx).value());
        self.dates.push(entity.clone());
    }
}

#[derive(Default)]
pub(super) struct DraftObservers {
    ids: Vec<EntityId>,
    subscriptions: Vec<Subscription>,
}

impl DraftObservers {
    fn refresh(&mut self, scan: DraftScan, cx: &mut Context<MainView>) {
        let ids = scan
            .inputs
            .iter()
            .map(Entity::entity_id)
            .chain(scan.tokens.iter().map(Entity::entity_id))
            .chain(scan.dates.iter().map(Entity::entity_id))
            .collect::<Vec<_>>();
        if self.ids == ids {
            return;
        }
        self.ids = ids;
        self.subscriptions.clear();
        // Observing entities rather than only Enter/submission also catches
        // invalid or still-pending text, while focus changes don't alter the stamp.
        for entity in &scan.inputs {
            self.subscriptions
                .push(cx.observe(entity, |_, _, cx| cx.notify()));
        }
        for entity in &scan.tokens {
            self.subscriptions
                .push(cx.observe(entity, |_, _, cx| cx.notify()));
        }
        for entity in &scan.dates {
            self.subscriptions
                .push(cx.observe(entity, |_, _, cx| cx.notify()));
        }
    }
}

impl NetworkEditorState {
    fn scan_draft(&self, cx: &App) -> DraftScan {
        let mut scan = DraftScan::default();
        scan.scalar(self.secret.mode());
        scan.scalar(self.text.len());
        for (key, input) in &self.text {
            scan.scalar(key);
            scan.input(input, cx);
        }
        scan.scalar(&self.toggles);
        scan.scalar(self.compression);
        scan.scalar(self.log_level.unwrap_or(self.original.console_log_level));
        for endpoints in [&self.peers, &self.listeners] {
            scan.scalar(endpoints.len());
            for row in endpoints {
                scan.scalar(&row.original);
                scan.scalar(row.clear);
                scan.input(&row.value, cx);
            }
        }
        scan.scalar(self.forwards.len());
        for row in &self.forwards {
            scan.scalar(row.protocol);
            scan.input(&row.bind, cx);
            scan.input(&row.destination, cx);
        }
        scan.tokens(&self.proxy_cidrs, cx);
        scan.tokens(&self.exit_nodes, cx);
        // The composer holds an unfinished endpoint until Add or Cancel.
        scan.scalar(self.show_peer_composer);
        self.extended.scan_draft(&mut scan, cx);
        self.dns.scan_draft(&mut scan, cx);
        self.acl.scan_draft(&mut scan, cx);
        self.wireguard.scan_draft(&mut scan, cx);
        scan
    }

    pub(super) fn capture_draft_baseline(&mut self, cx: &App) {
        self.draft_baseline = self.scan_draft(cx).values;
        self.draft_observers = DraftObservers::default();
    }

    pub(super) fn has_unsaved_changes(&self, cx: &App) -> bool {
        self.scan_draft(cx).values != self.draft_baseline
    }

    pub(crate) fn observe_draft_changes(&mut self, cx: &mut Context<MainView>) {
        let scan = self.scan_draft(cx);
        self.draft_observers.refresh(scan, cx);
    }

    pub(crate) fn stop_observing_draft(&mut self) {
        self.draft_observers = DraftObservers::default();
    }
}
