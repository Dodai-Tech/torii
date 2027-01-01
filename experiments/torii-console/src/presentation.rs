//! Platform-neutral Fusuma presentation; data is supplied by the host.

use fusuma::{Children, Env, Length, Program, Task, Ui, button, column, row, scroll, text};

use crate::status;

#[derive(Debug)]
pub(crate) enum CatalogState {
    Ready(Vec<AppSummary>),
    Error(String),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AppSummary {
    pub(crate) name: String,
    pub(crate) id: String,
    pub(crate) ports: Vec<String>,
}

/// Result of a host's snapshot load, without filesystem or clock access.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SnapshotFailure {
    Missing,
    Stale,
    Invalid,
    Unavailable,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Message {
    Status,
    Catalog,
    Example(status::Example),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Page {
    #[default]
    Status,
    Catalog,
}

#[derive(Debug)]
pub(crate) struct State {
    page: Page,
    catalog: CatalogState,
    example: status::Example,
    local: Option<Result<torii::status::v1::GatewayStatus, SnapshotFailure>>,
}

#[derive(Debug)]
pub(crate) struct Console;

impl State {
    pub(crate) fn new(
        catalog: CatalogState,
        local: Option<Result<torii::status::v1::GatewayStatus, SnapshotFailure>>,
    ) -> Self {
        Self {
            page: Page::default(),
            catalog,
            example: status::Example::default(),
            local,
        }
    }
}

impl Program for Console {
    type State = State;
    type Msg = Message;

    fn init() -> Self::State {
        // A host must inject real data via `with_state`; this fallback does no I/O.
        State::new(CatalogState::Error("Catalog not supplied".into()), None)
    }

    fn update(state: &mut Self::State, message: Message) -> Task<Message> {
        match message {
            Message::Status => state.page = Page::Status,
            Message::Catalog => state.page = Page::Catalog,
            Message::Example(example) => state.example = example,
        }
        Task::none()
    }

    fn view<'a>(state: &'a Self::State, _env: &Env) -> impl Children<Message> + 'a {
        (column((
            text("Torii Console").title(),
            text("Read-only prototype · no controller connection").caption(),
            text("Installation, DNS changes and host management are not available."),
            row((
                button("Gateway status").on_press(Message::Status),
                button("Apps catalog").on_press(Message::Catalog),
            ))
            .gap(8),
            scroll((page_view(state),)).height(Length::Fill(1)),
        ))
        .padding(20)
        .gap(12)
        .width(Length::Fill(1))
        .height(Length::Fill(1)),)
    }
}

fn page_view(state: &State) -> Ui<Message> {
    match state.page {
        Page::Catalog => catalog_view(&state.catalog),
        Page::Status => match &state.local {
            Some(result) => status::local_view(result),
            None => Ui::column(vec![
                status::view(state.example),
                Ui::caption("Choose a simulated example:"),
                Ui::button(
                    "Missing example",
                    Message::Example(status::Example::Missing),
                ),
                Ui::button(
                    "Observation example",
                    Message::Example(status::Example::Available),
                ),
                Ui::button("Stale example", Message::Example(status::Example::Stale)),
                Ui::button("Error example", Message::Example(status::Example::Error)),
            ])
            .gap(8),
        },
    }
}

/// Bytes a dynamic label may occupy, leaving room for the visible cut marker.
///
/// Fusuma 0.3.1 stores a label in [`fusuma::TEXT_CAP`] bytes and cuts longer
/// text at a character boundary without saying so; every dynamic string here
/// is bounded first, so the cut is visible instead of silent.
const LABEL_BYTES: usize = fusuma::TEXT_CAP - 4;

/// Marks text this view shortened; the toolkit would otherwise cut it silently.
const CUT: &str = " ...";

/// Escape controls and shorten UTF-8 text to the toolkit's label budget.
pub(crate) fn label(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        let piece = if ch.is_control() {
            ch.escape_default().collect::<String>()
        } else {
            ch.to_string()
        };
        if out.len() + piece.len() > LABEL_BYTES {
            out.push_str(CUT);
            return out;
        }
        out.push_str(&piece);
    }
    out
}

/// Escape opaque bytes (an interface name is not guaranteed UTF-8) within `budget`.
pub(crate) fn escaped_within(bytes: &[u8], budget: usize) -> String {
    let mut out = String::new();
    for byte in bytes {
        let piece: String = std::ascii::escape_default(*byte).map(char::from).collect();
        if out.len() + piece.len() > budget {
            out.push_str(CUT);
            return out;
        }
        out.push_str(&piece);
    }
    out
}

/// Escape and shorten opaque bytes to the toolkit's label budget.
pub(crate) fn label_bytes(bytes: &[u8]) -> String {
    escaped_within(bytes, LABEL_BYTES)
}

/// Rows the catalog page draws before it stops and says how many remain.
const MAX_APPS: usize = 40;
/// Ports shown for one app; the rest are counted, not silently dropped.
const MAX_PORTS: usize = 4;

fn catalog_view(state: &CatalogState) -> Ui<Message> {
    let mut content = Vec::new();
    match state {
        CatalogState::Ready(apps) if apps.is_empty() => {
            content.push(Ui::text("No apps available."))
        }
        CatalogState::Ready(apps) => {
            content.push(Ui::caption(format!("{} apps in catalog", apps.len())));
            for app in apps.iter().take(MAX_APPS) {
                content.push(Ui::text(label(&app.name)));
                content.push(Ui::caption(label(&format!("id: {}", app.id))));
                for port in app.ports.iter().take(MAX_PORTS) {
                    content.push(Ui::caption(label(&format!("port: {port}"))));
                }
                if app.ports.len() > MAX_PORTS {
                    content.push(Ui::caption(format!(
                        "+{} more ports for this app",
                        app.ports.len() - MAX_PORTS
                    )));
                }
            }
            if apps.len() > MAX_APPS {
                content.push(Ui::caption(format!(
                    "Showing first {MAX_APPS} of {} apps.",
                    apps.len()
                )));
            }
        }
        CatalogState::Error(error) => {
            content.push(Ui::text(label(&format!("Catalog unavailable: {error}"))))
        }
    }
    Ui::column(content).gap(8)
}

#[cfg(test)]
mod tests {
    use super::{AppSummary, CatalogState, Message, catalog_view};

    fn sample_catalog() -> CatalogState {
        CatalogState::Ready(vec![AppSummary {
            name: "AdGuard Home".into(),
            id: "fixture".into(),
            ports: vec![],
        }])
    }

    #[test]
    fn catalog_failure_and_empty_are_visible_in_fusuma_tree() {
        let error = CatalogState::Error("bad catalog".into());
        let view = catalog_view(&error);
        assert!(
            fusuma::doc::built::<Message, _>(&view)
                .texts()
                .iter()
                .any(|text| text.contains("Catalog unavailable: bad catalog"))
        );
        let empty = catalog_view(&CatalogState::Ready(Vec::new()));
        assert!(
            fusuma::doc::built::<Message, _>(&empty)
                .texts()
                .iter()
                .any(|text| text.contains("No apps available"))
        );
    }

    #[test]
    fn labels_escape_controls_and_cut_visibly_within_the_toolkit_budget() {
        use super::label;
        assert_eq!(label("a\nb"), "a\\nb");
        let cut = label(&"e".repeat(fusuma::TEXT_CAP * 2));
        assert!(cut.ends_with(" ..."), "{cut}");
        assert!(cut.len() <= fusuma::TEXT_CAP, "{}", cut.len());
        assert!(cut.is_char_boundary(cut.len()));
        let unicode = label(&"\u{e9}".repeat(fusuma::TEXT_CAP));
        assert!(unicode.len() <= fusuma::TEXT_CAP, "{}", unicode.len());
        assert!(std::str::from_utf8(unicode.as_bytes()).is_ok());
    }

    #[test]
    fn long_or_numerous_catalog_entries_are_bounded_and_counted() {
        use super::{MAX_APPS, MAX_PORTS, catalog_view};
        let apps = (0..MAX_APPS + 5)
            .map(|index| AppSummary {
                name: format!("App {index} {}", "x".repeat(120)),
                id: format!("id-{index}-{}", "y".repeat(120)),
                ports: (0..MAX_PORTS + 2)
                    .map(|port| format!("{port}/Tcp: {}", "z".repeat(80)))
                    .collect(),
            })
            .collect();
        let view = catalog_view(&CatalogState::Ready(apps));
        let built = fusuma::doc::built::<Message, _>(&view);
        let texts = built.texts();
        assert!(
            texts.iter().all(|text| text.len() <= fusuma::TEXT_CAP),
            "{texts:?}"
        );
        assert!(texts.iter().any(|text| text.ends_with(" ...")));
        assert!(
            texts
                .iter()
                .any(|text| text.contains("Showing first 40 of 45 apps.")),
            "{texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|text| text.contains("+2 more ports for this app")),
            "{texts:?}"
        );
    }

    #[test]
    fn injected_catalog_is_visible_in_fusuma_tree() {
        let state = sample_catalog();
        let view = catalog_view(&state);
        assert!(
            fusuma::doc::built::<Message, _>(&view)
                .texts()
                .iter()
                .any(|text| text.contains("AdGuard Home"))
        );
    }
    #[test]
    fn default_program_does_not_load_host_data() {
        use super::{Console, Program};
        let state = Console::init();
        assert!(
            matches!(state.catalog, CatalogState::Error(ref error) if error == "Catalog not supplied")
        );
        assert!(state.local.is_none());
    }

    #[test]
    fn injected_historical_snapshot_survives_navigation() {
        use super::{Console, Page, Program, State, page_view};
        let status = torii::status::v1::GatewayStatus {
            gateway_id: "fixture-gateway".into(),
            observed_at_unix_ms: Some(5),
            ..Default::default()
        };
        let mut state = State::new(sample_catalog(), Some(Ok(status)));
        let _ = Console::update(&mut state, Message::Catalog);
        assert_eq!(state.page, Page::Catalog);
        let _ = Console::update(&mut state, Message::Status);
        let view = page_view(&state);
        let built = fusuma::doc::built::<Message, _>(&view);
        let texts = built.texts();
        assert!(
            texts
                .iter()
                .any(|text| text.contains("historical observation"))
        );
        assert!(texts.iter().any(|text| text.contains("fixture-gateway")));
        assert!(!texts.iter().any(|text| text.contains("SIMULATED")));
    }

    #[test]
    fn navigation_selects_only_local_read_only_examples() {
        use super::{Console, Page, Program, State, page_view, status::Example};
        let mut state = State::new(sample_catalog(), None);
        assert_eq!(state.page, Page::Status);
        assert_eq!(state.example, Example::Missing);
        let _ = Console::update(&mut state, Message::Example(Example::Available));
        let status_view = page_view(&state);
        assert!(
            fusuma::doc::built::<Message, _>(&status_view)
                .texts()
                .iter()
                .any(|text| text.contains("SIMULATED EXAMPLES ONLY"))
        );
        let _ = Console::update(&mut state, Message::Catalog);
        assert_eq!(state.page, Page::Catalog);
        let catalog = page_view(&state);
        assert!(
            fusuma::doc::built::<Message, _>(&catalog)
                .texts()
                .iter()
                .any(|text| text.contains("AdGuard Home"))
        );
        let _ = Console::update(&mut state, Message::Status);
        assert_eq!(state.example, Example::Available);
    }
}
