#![warn(clippy::all)]
#![allow(clippy::type_complexity)]
#![deny(bare_trait_objects)]

#[allow(dead_code)]
mod cancel;
pub mod cli;
pub mod commands;
mod credentials;
mod crypto;
pub mod errors;
mod header_crypto;
mod header_io;
mod io_streams;
#[cfg(test)]
mod legacy_readers;
#[allow(dead_code)]
mod output;
#[allow(dead_code)]
mod platform;
mod progress;
mod proto;
mod shamir;
mod stream_crypto;
mod stream_pipeline;
pub mod terminal;
#[allow(dead_code)]
mod tree;
pub mod ui;
pub mod util;

// Owned io::Read/Write trait objects and their factories
pub type Reader = Box<dyn std::io::Read + Send>;
pub type Writer = Box<dyn std::io::Write + Send>;
pub type ReaderFactory = Box<dyn FnOnce() -> anyhow::Result<Reader>>;
pub type WriterFactory = Box<dyn FnOnce() -> anyhow::Result<Writer>>;

// See https://stackoverflow.com/a/27841363 for the full list.
pub const PKG_NAME: &str = env!("CARGO_PKG_NAME");
pub const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
