//! Presentation state for an offline, non-graphical Apps prototype.

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct App {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) summary: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Page {
    Loading,
    Error(String),
    Browse,
    Details { id: String },
    Preview { id: String, description: String },
}

#[derive(Debug)]
pub(crate) struct State {
    apps: Vec<App>,
    page: Page,
}

impl Default for State {
    fn default() -> Self {
        Self {
            apps: Vec::new(),
            page: Page::Loading,
        }
    }
}

impl State {
    pub(crate) fn page(&self) -> &Page {
        &self.page
    }

    pub(crate) fn loaded(&mut self, apps: Vec<App>) {
        self.apps = apps;
        self.page = Page::Browse;
    }

    pub(crate) fn failed(&mut self, message: String) {
        self.apps.clear();
        self.page = Page::Error(message);
    }

    pub(crate) fn select(&mut self, id: &str) {
        if matches!(self.page, Page::Browse) && self.apps.iter().any(|app| app.id == id) {
            self.page = Page::Details { id: id.into() };
        }
    }

    pub(crate) fn show_preview(&mut self, description: String) {
        if let Page::Details { id } = &self.page {
            self.page = Page::Preview {
                id: id.clone(),
                description,
            };
        }
    }

    pub(crate) fn back(&mut self) {
        self.page = match &self.page {
            Page::Preview { id, .. } => Page::Details { id: id.clone() },
            Page::Details { .. } => Page::Browse,
            _ => return,
        };
    }

    pub(crate) fn render(&self) -> String {
        let notice = "Prototype only — no app or DNS changes will be made.";
        match &self.page {
            Page::Loading => format!("Apps: loading\n{notice}"),
            Page::Error(message) => format!("Apps: unavailable: {message}\n{notice}"),
            Page::Browse if self.apps.is_empty() => format!("Apps: no apps available\n{notice}"),
            Page::Browse => {
                let rows = self
                    .apps
                    .iter()
                    .map(|app| format!("{} — {}", app.name, app.summary))
                    .collect::<Vec<_>>()
                    .join("\n");
                format!("Apps:\n{rows}\n{notice}")
            }
            Page::Details { id } => format!("App details: {id}\n{notice}"),
            Page::Preview { id, description } => format!(
                "Install preview: {id}\n{description}\nInstall unavailable. DNS is unchanged.\n{notice}"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{App, Page, State};

    fn app() -> App {
        App {
            id: "adguard-home".into(),
            name: "AdGuard Home".into(),
            summary: "DNS filtering".into(),
        }
    }

    #[test]
    fn browse_details_preview_and_back() {
        let mut state = State::default();
        assert_eq!(state.page(), &Page::Loading);
        state.loaded(vec![app()]);
        assert!(state.render().contains("AdGuard Home — DNS filtering"));
        state.select("adguard-home");
        assert!(matches!(state.page(), Page::Details { .. }));
        state.show_preview("Host: example".into());
        assert!(
            state
                .render()
                .contains("Install unavailable. DNS is unchanged.")
        );
        state.back();
        assert!(matches!(state.page(), Page::Details { .. }));
        state.back();
        assert_eq!(state.page(), &Page::Browse);
    }

    #[test]
    fn missing_selection_and_wrong_state_do_nothing() {
        let mut state = State::default();
        state.select("adguard-home");
        state.show_preview("must not show".into());
        assert_eq!(state.page(), &Page::Loading);
        state.loaded(vec![app()]);
        state.select("missing");
        state.show_preview("must not show".into());
        assert_eq!(state.page(), &Page::Browse);
    }

    #[test]
    fn loading_failure_and_empty_catalog_are_distinct() {
        let mut state = State::default();
        assert!(state.render().contains("loading"));
        state.failed("catalog unavailable".into());
        assert!(state.render().contains("catalog unavailable"));
        state.loaded(Vec::new());
        assert!(state.render().contains("no apps available"));
        state.select("adguard-home");
        assert_eq!(state.page(), &Page::Browse);
    }

    #[test]
    fn refreshed_catalog_discards_old_selection_and_preview() {
        let mut state = State::default();
        state.loaded(vec![app()]);
        state.select("adguard-home");
        state.show_preview("old".into());
        state.loaded(Vec::new());
        assert_eq!(state.page(), &Page::Browse);
        assert!(!state.render().contains("old"));
        state.select("adguard-home");
        assert_eq!(state.page(), &Page::Browse);
    }
}
