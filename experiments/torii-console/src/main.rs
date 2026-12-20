//! Read-only Fusuma desktop prototype backed by Torii's actual app catalog.

use fusuma::{Children, Env, Length, Program, Task, Ui, column, scroll, text};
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
enum Message {}

#[derive(Debug)]
struct Console;

impl Program for Console {
    type State = CatalogState;
    type Msg = Message;

    fn init() -> Self::State {
        CatalogState::from_result(load_catalog(None, None))
    }

    fn update(_state: &mut Self::State, message: Message) -> Task<Message> {
        match message {}
    }

    fn view<'a>(state: &'a Self::State, _env: &Env) -> impl Children<Message> + 'a {
        (column((
            text("Torii Console").title(),
            text("Apps catalog · read-only prototype").caption(),
            text("Installation, DNS changes and host management are not available."),
            scroll((catalog_view(state),)).height(Length::Fill(1)),
        ))
        .padding(20)
        .gap(12)
        .width(Length::Fill(1))
        .height(Length::Fill(1)),)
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
    run(
        fusuma::Runner::<Console, 256, 16, 0>::new,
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
}
