//! Read-only Fusuma desktop prototype backed by Torii's actual app catalog.

mod presentation;
mod snapshot;
mod status;

use fusuma_platform_desktop::{Options, RenderLayer, run};
use presentation::{AppSummary, CatalogState, Console, State};
use torii::apps::{Catalog, load_catalog};

fn catalog_state(result: Result<Catalog, String>) -> CatalogState {
    match result {
        Ok(catalog) => CatalogState::Ready(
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
        Err(error) => CatalogState::Error(error),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source = snapshot::parse(&std::env::args_os().skip(1).collect::<Vec<_>>())?;
    let local = source.map(|source| source.read(std::time::SystemTime::now()));
    let initial = State::new(catalog_state(load_catalog(None, None)), local);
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
    use super::{CatalogState, catalog_state, load_catalog};

    #[test]
    fn reads_real_catalog() -> Result<(), String> {
        let CatalogState::Ready(apps) = catalog_state(load_catalog(None, None)) else {
            return Err("catalog unavailable".into());
        };
        assert_eq!(apps[0].id, "adguard-home");
        assert!(apps[0].ports.iter().any(|port| port.contains("53/Udp")));
        Ok(())
    }
}
