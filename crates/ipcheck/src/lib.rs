//! IP / website lookup library — Rust port of the Python `ipcheck` package.

pub mod config;
pub mod dns;
pub mod geo;
pub mod history;
pub mod net;
pub mod output;
pub mod probe;
pub mod report;
pub mod web;

pub use history::cmd_history;
pub use report::{lookup, lookup_async, lookup_async_with_socks, lookup_with_socks};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
