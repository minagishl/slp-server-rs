//! switch-lan-play compatible UDP relay server library.

#[cfg(feature = "alloc-stats")]
pub mod alloc_stats;
pub mod auth;
pub mod monitor;
pub mod peer;
pub mod protocol;
pub mod server;
pub mod udp;

#[cfg(feature = "http-auth")]
pub use auth::HttpAuthProvider;
pub use auth::{AuthProvider, JsonAuthProvider, SimpleAuthProvider};
pub use monitor::MonitorState;
pub use server::{ServerConfig, SlpServer};
