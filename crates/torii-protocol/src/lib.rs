//! Transport-neutral Torii protocol messages.

/// The `torii.gateway.v1` Protocol Buffer package.
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/torii.gateway.v1.rs"));
}
