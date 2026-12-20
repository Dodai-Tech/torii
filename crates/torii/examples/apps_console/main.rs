//! Offline interaction prototype for the future Fusuma Apps page.
//!
//! This is an example, not a graphical console or an installer. All data below
//! is invented for illustration; no catalog, network or host is consulted.

mod model;

use model::{App, Page, State};

fn main() {
    let mut state = State::default();
    // Illustrative data, not a verified or installable catalog entry.
    state.loaded(vec![App {
        id: "adguard-home".into(),
        name: "AdGuard Home".into(),
        summary: "DNS filtering".into(),
    }]);
    println!("{}", state.render());
    state.select("adguard-home");
    println!("{}", state.render());
    state.show_preview("AdGuard Home on a selected Linux host".into());
    println!("{}", state.render());
    // The example never sends a create, install, or DNS-change request.
    assert!(matches!(state.page(), Page::Preview { .. }));
    state.back();
    state.failed("Demonstration: catalog unavailable".into());
    println!("{}", state.render());
}
