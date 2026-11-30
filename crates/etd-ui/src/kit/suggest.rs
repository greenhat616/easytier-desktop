//! Editable suggestions using the input's native list popup and keyboard navigation.
use crate::i18n::t;
use gpui_kit::{
    App, AppContext as _, Context, Entity, IntoElement, ParentElement as _, Render, Role,
    SharedString, Task, Window,
    component::{
        IndexPath,
        input::{Input, InputState},
        list::{ListDelegate, ListEvent, ListItem, ListState},
    },
};

struct Choices {
    id: &'static str,
    all: Vec<SharedString>,
    matches: Vec<usize>,
}

impl ListDelegate for Choices {
    type Item = ListItem;

    fn items_count(&self, _: usize, _: &App) -> usize {
        self.matches.len()
    }

    fn perform_search(
        &mut self,
        query: &str,
        _: &mut Window,
        _: &mut Context<ListState<Self>>,
    ) -> Task<()> {
        let query = query.to_lowercase();
        self.matches = self
            .all
            .iter()
            .enumerate()
            .filter_map(|(i, value)| value.to_lowercase().contains(&query).then_some(i))
            .collect();
        Task::ready(())
    }

    fn render_item(
        &mut self,
        ix: IndexPath,
        _: &mut Window,
        _: &mut Context<ListState<Self>>,
    ) -> Option<ListItem> {
        let &index = self.matches.get(ix.row)?;
        let value = self.all[index].clone();
        Some(
            ListItem::new((self.id, index))
                .accessibility_label(value.clone())
                .child(value),
        )
    }

    fn set_selected_index(
        &mut self,
        _: Option<IndexPath>,
        _: &mut Window,
        _: &mut Context<ListState<Self>>,
    ) {
    }
}

pub struct SuggestBox {
    id: &'static str,
    input: Entity<InputState>,
    list: Entity<ListState<Choices>>,
}

impl SuggestBox {
    pub fn new(
        id: &'static str,
        choices: Vec<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let input = cx.new(|cx| InputState::new(window, cx));
        let choices = Choices {
            id,
            matches: (0..choices.len()).collect(),
            all: choices,
        };
        let list = cx.new(|cx| ListState::new(choices, window, cx).searchable(false));
        cx.subscribe_in(&list, window, |this, list, ev: &ListEvent, w, cx| {
            if let ListEvent::Confirm(ix) = ev {
                let choices = list.read(cx).delegate();
                if let Some(&index) = choices.matches.get(ix.row) {
                    let value = choices.all[index].clone();
                    this.input
                        .update(cx, |input, cx| input.set_value(value, w, cx));
                }
            }
        })
        .detach();
        Self { id, input, list }
    }

    pub fn value(&self, cx: &App) -> SharedString {
        self.input.read(cx).value()
    }
}

impl Render for SuggestBox {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        Input::new(&self.input)
            .id(self.id)
            .role(Role::EditableComboBox)
            .aria_label(t!("kit.suggestions"))
            .list(&self.list)
    }
}
