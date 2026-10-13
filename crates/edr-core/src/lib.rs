//! User-space brain of the EDR engine.
//!
//! Data flows through the modules in this order:
//!
//! ```text
//! kernel ring buffer ─► event ─► enrich ─► detect ─► policy ─► enforcer (BPF maps)
//!                                   │          │         │
//!                                   └──────────┴─────────┴──► storage (SQLite evidence)
//! ```
//!
//! Nothing in this crate touches BPF directly: enforcement goes through the
//! [`policy::Enforcer`] trait, which the agent implements over BPF maps and
//! tests/replay implement in memory. That keeps every decision testable
//! without root or a kernel.

pub mod config;
pub mod control;
pub mod detect;
pub mod enrich;
pub mod event;
pub mod pipeline;
pub mod policy;
pub mod rules;
pub mod scenario;
pub mod storage;
pub mod util;

pub use config::Config;
pub use detect::Alert;
pub use event::{Event, EventData, EventKind};
pub use pipeline::Engine;
