//! Read-only Fusuma desktop prototype backed by Torii's actual app catalog.

use fusuma::{Children, Env, Length, Program, Task, Ui, button, column, row, scroll, text};

mod snapshot;
mod status;
use fusuma_platform_desktop::{Options, RenderLayer, run};
use torii::apps::{Catalog, load_catalog};

#[derive(Debug)]
enum CatalogState {
    Ready(Vec<AppSummary>),
    Error(String),
}

#[derive(Debug, PartialEq, Eq)]
struct AppSummary {
    name: String,
    id: String,
    ports: Vec<String>,
}

impl CatalogState {
    fn from_result(result: Result<Catalog, String>) -> Self {
        match result {
            Ok(catalog) => Self::Ready(
                catalog
                    .apps()
                    .iter()
                    .map(|app| AppSummary {
                        name: app.name().to_owned(),
                        id: app.id().to_owned(),
                        ports: app
                            .ports()
                            .iter()
                            .map(|p| format!("{}/{:?}: {}", p.port, p.protocol, p.purpose))
                            .collect(),
                    })
                    .collect(),
            ),
            Err(error) => Self::Error(error),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Message {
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
struct State {
    page: Page,
    catalog: CatalogState,
    example: status::Example,
    local: Option<Result<torii::status::v1::GatewayStatus, snapshot::Failure>>,
}

#[derive(Debug)]
struct Console;

impl Program for Console {
    type State = State;
    type Msg = Message;

    fn init() -> Self::State {
        State {
            page: Page::default(),
            catalog: CatalogState::from_result(load_catalog(None, None)),
            example: status::Example::default(),
            local: None,
        }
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

fn catalog_view(state: &CatalogState) -> Ui<Message> {
    let mut content = Vec::new();
    match state {
        CatalogState::Ready(apps) if apps.is_empty() => {
            content.push(Ui::text("No apps available."))
        }
        CatalogState::Ready(apps) => {
            for app in apps {
                content.push(Ui::text(format!("{} ({})", app.name, app.id)));
                for port in &app.ports {
                    content.push(Ui::caption(format!("Descriptive port: {port}")));
                }
            }
        }
        CatalogState::Error(error) => {
            content.push(Ui::text(format!("Catalog unavailable: {error}")))
        }
    }
    Ui::column(content).gap(8)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source = snapshot::parse(&std::env::args_os().skip(1).collect::<Vec<_>>())?;
    let mut initial = Console::init();
    initial.local = source.map(|source| source.read(std::time::SystemTime::now()));
    run(
        move |width, height| {
            fusuma::Runner::<Console, 256, 16, 0>::with_state(initial, width, height)
        },
        Options {
            title: "Torii Console — Prototype",
            size: (900, 700),
            build: RenderLayer::EMPTY,
            ..Options::default()
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CatalogState, Message, catalog_view, load_catalog};

    #[test]
    fn reads_real_catalog() -> Result<(), String> {
        let CatalogState::Ready(apps) = CatalogState::from_result(load_catalog(None, None)) else {
            return Err("catalog unavailable".into());
        };
        assert_eq!(apps[0].id, "adguard-home");
        assert!(apps[0].ports.iter().any(|port| port.contains("53/Udp")));
        Ok(())
    }

    #[test]
    fn catalog_failure_and_empty_are_visible_in_fusuma_tree() {
        let error = CatalogState::from_result(Err("bad catalog".into()));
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
    fn real_catalog_is_visible_in_fusuma_tree() {
        let state = CatalogState::from_result(load_catalog(None, None));
        let view = catalog_view(&state);
        assert!(
            fusuma::doc::built::<Message, _>(&view)
                .texts()
                .iter()
                .any(|text| text.contains("AdGuard Home"))
        );
    }
    #[test]
    fn navigation_selects_only_local_read_only_examples() {
        use super::{Console, Page, Program, page_view, status::Example};
        let mut state = Console::init();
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
