//! The signed Nix automation routes and the public cache owner's form.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::flake_ref::RefKind;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Source {
    pub repository: String,
    pub kind: RefKind,
    pub reference: String,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct Schedule {
    /// Minute of the UTC day, 0 through 1439.
    pub utc_minute: u16,
    pub repeat_hours: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetRuleRequest {
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default)]
    pub daily_limit_version: Option<i64>,
    pub source: Source,
    /// A NixOS configuration for a deployment, a flake output for publishing.
    pub output: String,
    #[serde(default)]
    pub schedule: Option<Schedule>,
    #[serde(default)]
    pub events: bool,
    /// The most builds rules that follow events start for the target in one
    /// UTC day. Without it the target keeps its limit, or starts with 100.
    #[serde(default)]
    pub daily_limit: Option<u8>,
    pub max_seconds: u32,
    #[serde(default)]
    pub deploy_key: Option<Uuid>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeStateRequest {
    pub version: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rule {
    pub id: Uuid,
    pub target: Uuid,
    pub version: i64,
    pub daily_limit_version: i64,
    pub source: Source,
    pub output: String,
    pub schedule: Option<Schedule>,
    pub events: bool,
    pub daily_limit: u8,
    pub max_seconds: u32,
    pub deploy_key: Option<Uuid>,
    pub state: String,
    pub next_check: Option<DateTime<Utc>>,
    pub latest_build: Option<Uuid>,
    pub latest_deployment: Option<Uuid>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ListRules {
    pub rules: Vec<Rule>,
    pub next: Option<Uuid>,
}
