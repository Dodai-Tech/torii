//! Offline interaction prototype for the future Fusuma Apps page.
//!
//! This is an example, not a graphical console or installer. The target below
//! is illustrative and is never discovered, contacted, or changed.

mod model;

use model::{Page, State};
use torii::apps::{Architecture, InstallRequest, load_catalog, plan_install};

fn main() -> Result<(), String> {
    let catalog = load_catalog(None, None)?;
    let mut state = State::default();
    state.loaded(&catalog);
    println!("{}", state.render());

    let request = InstallRequest {
        app_id: "adguard-home".into(),
        host: "sample-pi".into(),
        architecture: Architecture::Aarch64,
        network: "sample-lan".into(),
    };
    state.select(&request.app_id);
    println!("{}", state.render());
    let plan = plan_install(&catalog, &request)?;
    if !state.show_preview(plan) {
        return Err("preview did not match selected app".into());
    }
    println!("{}", state.render());
    assert!(matches!(state.page(), Page::Preview { .. }));
    state.back();
    state.failed("Demonstration: catalog unavailable".into());
    println!("{}", state.render());
    Ok(())
}
