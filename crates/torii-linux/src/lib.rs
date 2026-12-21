//! Linux inventory and isolated firewall integration.
pub use torii_config::{Config, parse_config};
pub mod firewall;
pub mod inventory;
pub mod lab_firewall;
