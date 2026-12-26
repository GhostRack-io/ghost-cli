use anyhow::{Result, bail, ensure};
use clap::{Args, Subcommand, ValueEnum};
use ghostrack_client_api::{
    flake_ref::RefKind,
    nix_automation::{ChangeStateRequest, ListRules, Rule, Schedule, SetRuleRequest, Source},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{ApiClient, fresh_idempotency_key};

use super::app_mutation;

const PUBLIC: &str = "/public/automation";

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Kind {
    Branch,
    Tag,
}

#[derive(Args)]
pub(crate) struct Settings {
    /// Public flake repository, with optional ?dir=SUBDIRECTORY.
    #[arg(long)]
    source: String,
    /// Whether to follow a branch or a tag.
    #[arg(long, value_enum)]
    kind: Kind,
    /// Exact branch or tag name.
    #[arg(long)]
    reference: String,
    /// Delegate's did:key for a native Radicle branch or tag.
    #[arg(long)]
    namespace: Option<String>,
    /// NixOS configuration or public flake output.
    #[arg(long)]
    output: String,
    /// Time in UTC (HH:MM) anchoring each scheduled interval.
    #[arg(long, requires = "repeat_hours", value_parser = minute)]
    time: Option<u16>,
    /// Number of hours between scheduled builds.
    #[arg(long, requires = "time", value_parser = clap::value_parser!(u16).range(1..=168))]
    repeat_hours: Option<u16>,
    /// Also follow verified source events.
    #[arg(long)]
    events: bool,
    /// The most builds events and tag prefixes may start for the target in
    /// one UTC day. Schedules of a branch or an exact tag have no limit. If
    /// omitted, the target keeps its limit, or starts with 10.
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=100))]
    daily_limit: Option<u8>,
    /// Maximum build time in seconds.
    #[arg(long, value_parser = clap::value_parser!(u32).range(60..=43200))]
    max_seconds: u32,
    /// The current rule version when editing an existing rule.
    #[arg(long)]
    version: Option<i64>,
    /// The current target cap version when changing its daily limit.
    #[arg(long)]
    daily_limit_version: Option<i64>,
}

fn minute(text: &str) -> Result<u16, String> {
    let parse = || {
        let (hour, minute) = text.split_once(':')?;
        let hour = hour.parse::<u16>().ok()?;
        let minute = minute.parse::<u16>().ok()?;
        (hour < 24 && minute < 60).then(|| hour * 60 + minute)
    };
    parse().ok_or_else(|| "use a UTC time between 00:00 and 23:59".into())
}

impl Settings {
    fn rule(&self, deploy_key: Option<Uuid>) -> Result<SetRuleRequest> {
        let schedule = self
            .time
            .zip(self.repeat_hours)
            .map(|(utc_minute, repeat_hours)| Schedule {
                utc_minute,
                repeat_hours,
            });
        ensure!(
            self.events || schedule.is_some(),
            "choose a schedule or --events"
        );
        Ok(SetRuleRequest {
            version: self.version,
            daily_limit_version: self.daily_limit_version,
            source: Source {
                repository: self.source.clone(),
                kind: match self.kind {
                    Kind::Branch => RefKind::Branch,
                    Kind::Tag => RefKind::Tag,
                },
                reference: self.reference.clone(),
                namespace: self.namespace.clone(),
            },
            output: self.output.clone(),
            schedule,
            events: self.events,
            daily_limit: self.daily_limit,
            max_seconds: self.max_seconds,
            deploy_key,
        })
    }
}

#[derive(Subcommand)]
pub(crate) enum DeploymentCommand {
    /// Follow a public source and deploy its new generations.
    Set {
        /// The instance ID.
        instance: Uuid,
        /// ID of an existing Deploy key scoped to this instance.
        #[arg(long)]
        deploy_key: Uuid,
        #[command(flatten)]
        settings: Settings,
    },
    /// Read the deployment rule and its latest build and deployment.
    Status {
        /// The instance ID.
        instance: Uuid,
    },
    /// Pause new builds and deployments.
    Pause {
        /// The instance ID.
        instance: Uuid,
        /// The current rule version.
        #[arg(long)]
        version: i64,
    },
    /// Resume from the latest public revision.
    Resume {
        /// The instance ID.
        instance: Uuid,
        /// The current rule version.
        #[arg(long)]
        version: i64,
    },
}

#[derive(Subcommand)]
pub(crate) enum PublicCommand {
    /// Create a publishing rule, or edit an exact rule with --rule.
    Set {
        /// The existing rule ID when editing.
        #[arg(long)]
        rule: Option<Uuid>,
        #[command(flatten)]
        settings: Settings,
    },
    /// List the account's publishing rules or one project's rules.
    List {
        /// Show only the rules for this public cache project ID.
        #[arg(long)]
        project: Option<Uuid>,
    },
    /// Pause new builds and releases.
    Pause {
        /// The publishing rule ID.
        rule: Uuid,
        /// The current rule version.
        #[arg(long)]
        version: i64,
    },
    /// Resume publishing from the latest public revision.
    Resume {
        /// The publishing rule ID.
        rule: Uuid,
        /// The current rule version.
        #[arg(long)]
        version: i64,
    },
}

fn display(rule: &Rule, deployment: bool) -> Result<Value> {
    let mut result = serde_json::to_value(rule)?;
    if let Some(build) = rule.latest_build {
        result["build_status"] = json!(format!("ghost nixos build --follow {build}"));
    }
    if deployment {
        if let Some(job) = rule.latest_deployment {
            result["deployment_status"] =
                json!(format!("ghost nixos status {} {job}", rule.target));
        }
    } else {
        result["releases"] = json!("ghost nixos public list");
    }
    Ok(result)
}

async fn change(api: &ApiClient, target: &str, body: Value, deployment: bool) -> Result<Value> {
    let answer = app_mutation(api, "POST", target, Some(&body), &fresh_idempotency_key()).await?;
    display(&serde_json::from_value(answer)?, deployment)
}

pub(super) async fn deployment(api: &ApiClient, command: &DeploymentCommand) -> Result<Value> {
    match command {
        DeploymentCommand::Set {
            instance,
            deploy_key,
            settings,
        } => {
            change(
                api,
                &format!("/automation/deployments/{instance}"),
                serde_json::to_value(settings.rule(Some(*deploy_key))?)?,
                true,
            )
            .await
        }
        DeploymentCommand::Status { instance } => {
            let answer = api
                .app(
                    "nix",
                    "GET",
                    &format!("/automation/deployments/{instance}"),
                    None,
                    None,
                )
                .await?;
            display(&serde_json::from_value(answer)?, true)
        }
        DeploymentCommand::Pause { instance, version }
        | DeploymentCommand::Resume { instance, version } => {
            let action = if matches!(command, DeploymentCommand::Pause { .. }) {
                "pause"
            } else {
                "resume"
            };
            change(
                api,
                &format!("/automation/deployments/{instance}/{action}"),
                serde_json::to_value(ChangeStateRequest { version: *version })?,
                true,
            )
            .await
        }
    }
}

pub(super) async fn public(api: &ApiClient, command: &PublicCommand) -> Result<Value> {
    match command {
        PublicCommand::Set { rule, settings } => {
            let target = rule.map_or_else(|| PUBLIC.to_owned(), |rule| format!("{PUBLIC}/{rule}"));
            ensure!(
                rule.is_some() == settings.version.is_some(),
                "editing requires both --rule and --version"
            );
            change(
                api,
                &target,
                serde_json::to_value(settings.rule(None)?)?,
                false,
            )
            .await
        }
        PublicCommand::List { project } => {
            let mut results = Vec::new();
            let mut after = None;
            loop {
                let mut params = Vec::new();
                if let Some(project) = project {
                    params.push(format!("project={project}"));
                }
                if let Some(after) = after {
                    params.push(format!("after={after}"));
                }
                let target = if params.is_empty() {
                    PUBLIC.to_owned()
                } else {
                    format!("{PUBLIC}?{}", params.join("&"))
                };
                let answer = api.app("nix", "GET", &target, None, None).await?;
                let page: ListRules = serde_json::from_value(answer)?;
                for rule in page.rules {
                    results.push(display(&rule, false)?);
                }
                if page.next.is_none() {
                    return Ok(Value::Array(results));
                }
                if page.next == after {
                    bail!("automation rules returned the same page twice");
                }
                after = page.next;
            }
        }
        PublicCommand::Pause { rule, version } | PublicCommand::Resume { rule, version } => {
            let action = if matches!(command, PublicCommand::Pause { .. }) {
                "pause"
            } else {
                "resume"
            };
            change(
                api,
                &format!("{PUBLIC}/{rule}/{action}"),
                serde_json::to_value(ChangeStateRequest { version: *version })?,
                false,
            )
            .await
        }
    }
}
