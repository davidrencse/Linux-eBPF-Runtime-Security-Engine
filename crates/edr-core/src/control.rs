//! Management protocol between the `edr` CLI and the running agent:
//! one JSON request per line on a root-only Unix socket, one JSON response back.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

use crate::config::Mode;
use crate::policy::{Posture, Restrict};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    Policies,
    Risk {
        #[serde(default)]
        limit: usize,
    },
    Quarantine {
        tgid: u32,
        #[serde(default)]
        restrict: Vec<Restrict>,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    BlockExec {
        path: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    BlockDest {
        addr: IpAddr,
        #[serde(default)]
        port: u16,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    Kill {
        tgid: u32,
    },
    Release {
        id: u32,
    },
    /// `posture: None` hands control back to the automatic posture.
    SetPosture {
        posture: Option<Posture>,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    SetMode {
        mode: Mode,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default)]
    pub data: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    pub fn ok(data: impl Serialize) -> Self {
        Self {
            ok: true,
            data: serde_json::to_value(data).unwrap_or(serde_json::Value::Null),
            error: None,
        }
    }

    pub fn err(e: impl std::fmt::Display) -> Self {
        Self {
            ok: false,
            data: serde_json::Value::Null,
            error: Some(e.to_string()),
        }
    }
}
