// Scaffold note: some items (mux frames, the in-memory transport, parts of the
// secure channel) are exercised only by tests until every milestone lands.
// Silence dead-code warnings until then.
#![allow(dead_code)]

pub mod cli;
pub mod config;
pub mod connect;
pub mod control;
pub mod events;
pub mod faultproxy;
pub mod forward;
pub mod hello;
pub mod keys;
pub mod metrics;
pub mod mux;
pub mod proto;
pub mod secure;
pub mod serve;
pub mod session;
pub mod stdio;
#[cfg(test)]
mod testlog;
pub mod transport;
