//! `ghost nixos public`: the account's projects and releases in the public
//! cache, and pinning, unpinning and deleting a release.

use anyhow::{Context as _, Result, bail};
use clap::Subcommand;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{ApiClient, api::rejection};

use super::app_mutation;

#[derive(Subcommand)]
pub(crate) enum PublicCommand {
    /// Build and publish new revisions of a public source.
    Automation {
        #[command(subcommand)]
        command: super::automation::PublicCommand,
    },
    /// List your public projects, or one project's releases.
    List {
        /// Repository of the project, as `ghost nixos public list` shows
        /// it: lists its releases.
        repository: Option<String>,
    },
    /// Keep a release whatever the retention rules say.
    Pin {
        /// ID of the release.
        release: Uuid,
    },
    /// Let the retention rules apply to a release again.
    Unpin {
        /// ID of the release.
        release: Uuid,
    },
    /// Withdraw a release from the public cache now.
    Delete {
        /// ID of the release.
        release: Uuid,
        /// Delete without asking.
        #[arg(long)]
        yes: bool,
    },
}

/// What an older backend answers for a route or parameter it lacks.
const OLDER: &str = "the Nix app's public cache API is older than this ghost; it cannot list \
                     public projects or more releases yet";

pub(super) async fn execute(api: &ApiClient, command: &PublicCommand) -> Result<Value> {
    match command {
        PublicCommand::Automation { command } => super::automation::public(api, command).await,
        PublicCommand::List { repository: None } => Ok(Value::Array(projects(api).await?)),
        PublicCommand::List {
            repository: Some(repository),
        } => {
            let project = projects(api)
                .await?
                .into_iter()
                .find(|project| project["repository"].as_str() == Some(repository.as_str()))
                .with_context(|| format!("you have no public project {repository}"))?;
            let project: Uuid = serde_json::from_value(project["project_id"].clone())
                .context("invalid public project")?;
            Ok(Value::Array(
                releases(api, project)
                    .await?
                    .iter()
                    .map(release_row)
                    .collect(),
            ))
        }
        PublicCommand::Pin { release } => pin(api, *release, "pin").await,
        PublicCommand::Unpin { release } => pin(api, *release, "unpin").await,
        PublicCommand::Delete { release, yes } => {
            use std::io::IsTerminal as _;

            let question = format!(
                "Delete release {release}? It is withdrawn from the public cache now; this \
                 cannot be undone."
            );
            if !crate::backup_file::consent(
                &question,
                *yes,
                std::io::stdin().is_terminal(),
                &mut std::io::stdin().lock(),
                &mut std::io::stderr(),
            )? {
                bail!("Nothing was deleted.");
            }
            app_mutation(
                api,
                "DELETE",
                &format!("/public/releases/{release}"),
                None,
                &crate::fresh_idempotency_key(),
            )
            .await?;
            Ok(json!({ "release_id": release, "state": "deleted" }))
        }
    }
}

async fn pin(api: &ApiClient, release: Uuid, action: &str) -> Result<Value> {
    let answer = app_mutation(
        api,
        "POST",
        &format!("/public/releases/{release}/{action}"),
        Some(&json!({})),
        &crate::fresh_idempotency_key(),
    )
    .await?;
    Ok(release_row(&answer))
}

/// Read every page of `path` (`?` or `&` after it), the list `field` of
/// each: `after` is sent only for the pages after the first. An older
/// backend answers 404 for a route it lacks and 400 for `after`.
async fn pages(api: &ApiClient, path: &str, field: &str) -> Result<Vec<Value>> {
    let mut items = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let target = match &after {
            None => path.trim_end_matches(['?', '&']).to_owned(),
            Some(after) => format!("{path}after={after}"),
        };
        let mut page = match api.app("nix", "GET", &target, None, None).await {
            Err(error)
                if rejection(&error).is_some_and(|answer| {
                    answer.status == 404 && path.starts_with("/public/projects")
                        || answer.status == 400 && after.is_some()
                }) =>
            {
                bail!(OLDER)
            }
            result => result?,
        };
        let Value::Array(list) = page[field].take() else {
            bail!("invalid public cache list");
        };
        items.extend(list);
        match page["next"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => return Ok(items),
        }
    }
}

async fn projects(api: &ApiClient) -> Result<Vec<Value>> {
    pages(api, "/public/projects?", "projects").await
}

async fn releases(api: &ApiClient, project: Uuid) -> Result<Vec<Value>> {
    pages(
        api,
        &format!("/public/releases?project={project}&"),
        "releases",
    )
    .await
}

/// A release as a row: its ID, commit, output, size, downloads of the last
/// 7 days, whether it is pinned, and when it was created and withdrawn.
fn release_row(release: &Value) -> Value {
    let commit = release["commit"].as_str().unwrap_or_default();
    json!({
        "release_id": release["generation_id"],
        "commit": commit.get(..12).unwrap_or(commit),
        "output": release["output"],
        "size_bytes": release["output_bytes"],
        "downloads_7d": release["downloads_7d"],
        "downloads_7d_bytes": release["bytes_7d"],
        "pinned": release["pinned_at"].is_string(),
        "created_at": release["created_at"],
        "withdrawn_at": release["withdrawn_at"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{canned_server, request_lines};

    const PROJECT: &str = "0199a0b0-0000-7000-8000-0000000000a1";
    const RELEASE: &str = "0199a0b0-0000-7000-8000-0000000000b1";

    fn api(url: &str) -> ApiClient {
        ApiClient::new(
            url,
            Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
        )
        .unwrap()
    }

    fn release() -> Value {
        json!({
            "generation_id": RELEASE, "project_id": PROJECT, "repository": "github:org/site",
            "build_id": RELEASE, "source_ref": "github:org/site/0123456789abcdef0123456789abcdef01234567",
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "output": "packages.x86_64-linux.default",
            "created_at": "2026-12-10T10:00:00Z", "pinned_at": "2026-12-10T11:00:00Z",
            "withdrawn_at": null, "output_bytes": 83_886_080, "downloads_7d": 12, "bytes_7d": 1_048_576,
        })
    }

    #[tokio::test]
    async fn a_project_is_found_by_repository_and_its_releases_read_page_by_page() {
        let other = json!({"project_id": "0199a0b0-0000-7000-8000-0000000000a2",
                           "repository": "github:org/other", "releases": 0, "stored_bytes": 0,
                           "downloads_30d_bytes": 0, "month_cost_microusd": 0});
        let site = json!({"project_id": PROJECT, "repository": "github:org/site", "releases": 1,
                          "stored_bytes": 1024, "downloads_30d_bytes": 2048,
                          "month_cost_microusd": 10});
        let (url, received) = canned_server(vec![
            (
                200,
                json!({"projects": [other], "next": "0199a0b0-0000-7000-8000-0000000000a2"})
                    .to_string(),
            ),
            (200, json!({"projects": [site]}).to_string()),
            (
                200,
                json!({"releases": [release()], "next": RELEASE}).to_string(),
            ),
            (200, json!({"releases": []}).to_string()),
        ])
        .await;
        let rows = execute(
            &api(&url),
            &PublicCommand::List {
                repository: Some("github:org/site".into()),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            rows,
            json!([{
                "release_id": RELEASE, "commit": "0123456789ab",
                "output": "packages.x86_64-linux.default", "size_bytes": 83_886_080,
                "downloads_7d": 12, "downloads_7d_bytes": 1_048_576, "pinned": true,
                "created_at": "2026-12-10T10:00:00Z", "withdrawn_at": null,
            }])
        );
        assert_eq!(
            request_lines(&received),
            [
                "GET /v1/apps/nix/public/projects".to_owned(),
                "GET /v1/apps/nix/public/projects?after=0199a0b0-0000-7000-8000-0000000000a2"
                    .to_owned(),
                format!("GET /v1/apps/nix/public/releases?project={PROJECT}"),
                format!("GET /v1/apps/nix/public/releases?project={PROJECT}&after={RELEASE}"),
            ]
        );
    }

    /// The lists print as tables: sizes, money and times as `ghost` says
    /// them.
    #[test]
    fn the_lists_print_as_tables() {
        use crate::pretty::{Terminal, render};

        let projects = json!([{"project_id": PROJECT, "repository": "github:org/site",
                               "releases": 3, "stored_bytes": 5_368_709_120_u64,
                               "downloads_30d_bytes": 734_003_200, "month_cost_microusd": 12_340}]);
        let table = render(&projects, Terminal::plain());
        let lines: Vec<&str> = table.lines().map(str::trim_end).collect();
        assert_eq!(lines.len(), 2, "{table}");
        for heading in [
            "PROJECT_ID",
            "REPOSITORY",
            "RELEASES",
            "STORED",
            "DOWNLOADS_30D",
            "MONTH_COST",
        ] {
            assert!(lines[0].contains(heading), "{heading}: {table}");
        }
        for cell in [PROJECT, "github:org/site", "5 GiB", "700 MiB", "$0.01"] {
            assert!(lines[1].contains(cell), "{cell}: {table}");
        }
        let releases = Value::Array(vec![release_row(&release())]);
        let table = render(&releases, Terminal::plain());
        let lines: Vec<&str> = table.lines().map(str::trim_end).collect();
        assert_eq!(lines.len(), 2, "{table}");
        assert!(lines[0].trim_start().starts_with("RELEASE_ID"), "{table}");
        for cell in [
            RELEASE,
            "0123456789ab",
            "80 MiB",
            "1 MiB",
            "yes",
            "2026-12-10 10:00:00 UTC",
        ] {
            assert!(lines[1].contains(cell), "{cell}: {table}");
        }
    }

    #[tokio::test]
    async fn an_older_backend_is_named() {
        let (url, _) = canned_server(vec![(404, String::new())]).await;
        let error = execute(&api(&url), &PublicCommand::List { repository: None })
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), OLDER);
        let (url, _) = canned_server(vec![
            (
                200,
                json!({"projects": [{"project_id": PROJECT, "repository": "r"}]}).to_string(),
            ),
            (
                200,
                json!({"releases": [release()], "next": RELEASE}).to_string(),
            ),
            (400, String::new()),
        ])
        .await;
        let error = execute(
            &api(&url),
            &PublicCommand::List {
                repository: Some("r".into()),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), OLDER);
        // Another repository is not one of the account's.
        let (url, _) = canned_server(vec![(200, json!({"projects": []}).to_string())]).await;
        let error = execute(
            &api(&url),
            &PublicCommand::List {
                repository: Some("github:org/none".into()),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "you have no public project github:org/none"
        );
    }

    #[tokio::test]
    async fn pin_unpin_and_delete_send_their_mutations() {
        let (url, received) = canned_server(vec![
            (200, release().to_string()),
            (200, json!({"pinned_at": null}).to_string()),
            (204, String::new()),
        ])
        .await;
        let release: Uuid = RELEASE.parse().unwrap();
        let api = api(&url);
        let pinned = execute(&api, &PublicCommand::Pin { release })
            .await
            .unwrap();
        assert_eq!(pinned["pinned"], true);
        let unpinned = execute(&api, &PublicCommand::Unpin { release })
            .await
            .unwrap();
        assert_eq!(unpinned["pinned"], false);
        let deleted = execute(&api, &PublicCommand::Delete { release, yes: true })
            .await
            .unwrap();
        assert_eq!(deleted, json!({"release_id": RELEASE, "state": "deleted"}));
        assert_eq!(
            request_lines(&received),
            [
                format!("POST /api/mut/v1/apps/nix/public/releases/{RELEASE}/pin"),
                format!("POST /api/mut/v1/apps/nix/public/releases/{RELEASE}/unpin"),
                format!("DELETE /api/mut/v1/apps/nix/public/releases/{RELEASE}"),
            ]
        );
    }
}
