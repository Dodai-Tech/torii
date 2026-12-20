//! Presentation state for an offline, non-graphical Apps prototype.

use torii::apps::{App, Catalog, InstallPlan};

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

    pub(crate) fn loaded(&mut self, catalog: &Catalog) {
        self.apps = catalog.apps().to_vec();
        self.page = Page::Browse;
    }

    pub(crate) fn failed(&mut self, message: String) {
        self.apps.clear();
        self.page = Page::Error(message);
    }

    pub(crate) fn select(&mut self, id: &str) {
        if matches!(self.page, Page::Browse) && self.apps.iter().any(|app| app.id() == id) {
            self.page = Page::Details { id: id.into() };
        }
    }

    /// Display only a plan corresponding to the selected catalog entry.
    pub(crate) fn show_preview(&mut self, plan: InstallPlan) -> bool {
        if let Page::Details { id } = &self.page
            && id == plan.app().id()
            && id == &plan.request().app_id
        {
            self.page = Page::Preview {
                id: id.clone(),
                description: render_plan(&plan),
            };
            return true;
        }
        false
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
            Page::Browse => {
                let rows = self
                    .apps
                    .iter()
                    .map(|app| format!("{} ({})", app.name(), app.id()))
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

fn render_plan(plan: &InstallPlan) -> String {
    let target = plan.request();
    let ports = plan
        .app()
        .ports()
        .iter()
        .map(|port| format!("  {}/{:?}: {}", port.port, port.protocol, port.purpose))
        .collect::<Vec<_>>()
        .join("\n");
    let blockers = plan
        .prerequisites()
        .iter()
        .map(|item| format!("  - {item}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "App: {}\nTarget (unverified): host={}, architecture={:?}, network={}\nRuntime intent: {:?}, {:?}\nDescriptive ports (not published):\n{ports}\nUnresolved prerequisites:\n{blockers}",
        plan.app().name(),
        target.host,
        target.architecture,
        target.network,
        plan.runtime(),
        plan.isolation()
    )
}

#[cfg(test)]
mod tests {
    use super::{Page, State};
    use torii::apps::{
        Architecture, Catalog, InstallPlan, InstallRequest, load_catalog, plan_install,
    };

    fn catalog() -> Catalog {
        load_catalog(None, None).expect("valid built-in catalog")
    }

    fn plan(catalog: &Catalog) -> InstallPlan {
        plan_install(
            catalog,
            &InstallRequest {
                app_id: "adguard-home".into(),
                host: "sample-pi".into(),
                architecture: Architecture::Aarch64,
                network: "sample-lan".into(),
            },
        )
        .expect("valid example request")
    }

    #[test]
    fn browse_details_preview_and_back() {
        let catalog = catalog();
        let mut state = State::default();
        assert_eq!(state.page(), &Page::Loading);
        state.loaded(&catalog);
        assert!(state.render().contains("AdGuard Home (adguard-home)"));
        state.select("adguard-home");
        assert!(matches!(state.page(), Page::Details { .. }));
        assert!(state.show_preview(plan(&catalog)));
        let output = state.render();
        for expected in [
            "host=sample-pi",
            "architecture=Aarch64",
            "network=sample-lan",
            "53/Udp",
            "53/Tcp",
            "Unresolved prerequisites:",
            "Install unavailable. DNS is unchanged.",
        ] {
            assert!(output.contains(expected), "missing {expected}: {output}");
        }
        for prerequisite in plan(&catalog).prerequisites() {
            assert!(output.contains(prerequisite));
        }
        assert!(!output.to_lowercase().contains("ready"));
        state.back();
        assert!(matches!(state.page(), Page::Details { .. }));
        state.back();
        assert_eq!(state.page(), &Page::Browse);
    }

    #[test]
    fn missing_selection_and_wrong_state_do_nothing() {
        let catalog = catalog();
        let mut state = State::default();
        state.select("adguard-home");
        assert!(!state.show_preview(plan(&catalog)));
        assert_eq!(state.page(), &Page::Loading);
        state.loaded(&catalog);
        state.select("missing");
        assert!(!state.show_preview(plan(&catalog)));
        assert_eq!(state.page(), &Page::Browse);
    }

    #[test]
    fn preview_rejects_plan_for_different_app() {
        let original = catalog();
        let other_data =
            include_str!("../../../../catalog/apps.toml").replace("adguard-home", "other-app");
        let other = load_catalog(Some(&other_data), None).expect("valid replacement catalog");
        let mut state = State::default();
        state.loaded(&other);
        state.select("other-app");
        assert!(!state.show_preview(plan(&original)));
        assert_eq!(
            state.page(),
            &Page::Details {
                id: "other-app".into()
            }
        );
        assert!(!state.render().contains("Install preview"));
    }

    #[test]
    fn loading_failure_and_rejected_empty_catalog_are_distinct() {
        let mut state = State::default();
        assert!(state.render().contains("loading"));
        state.failed("catalog unavailable".into());
        assert!(state.render().contains("catalog unavailable"));
        assert!(load_catalog(Some("apps = []"), None).is_err());
        state.select("adguard-home");
        assert!(matches!(state.page(), Page::Error(_)));
    }

    #[test]
    fn refreshed_catalog_discards_old_selection_and_preview() {
        let catalog = catalog();
        let mut state = State::default();
        state.loaded(&catalog);
        state.select("adguard-home");
        assert!(state.show_preview(plan(&catalog)));
        state.loaded(&catalog);
        assert_eq!(state.page(), &Page::Browse);
        assert!(!state.render().contains("Unresolved prerequisites"));
    }
}
