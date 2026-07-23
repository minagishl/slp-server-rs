//! switch-lan-play compatible UDP relay server library.

pub mod auth;
pub mod monitor;
pub mod peer;
pub mod protocol;
pub mod server;

pub use auth::{AuthProvider, HttpAuthProvider, JsonAuthProvider, SimpleAuthProvider};
pub use monitor::MonitorState;
pub use server::{ServerConfig, SlpServer};
