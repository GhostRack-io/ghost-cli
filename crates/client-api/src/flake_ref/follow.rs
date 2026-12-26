use serde::{Deserialize, Serialize};

use super::{FlakeRefError, check, git_ref, is_commit};

/// The namespace of an exact public source reference.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefKind {
    Branch,
    Tag,
}

/// Validate a Git ref name and add its branch or tag namespace.
///
/// # Errors
/// The name is not an accepted branch or tag name.
pub fn exact_ref(kind: RefKind, name: &str) -> Result<String, FlakeRefError> {
    if !git_ref(name)
        || name == "@"
        || name
            .split('/')
            .any(|part| part.starts_with('.') || part.strip_suffix(".lock").is_some())
    {
        return Err(FlakeRefError::Invalid("ref"));
    }
    let namespace = match kind {
        RefKind::Branch => "heads",
        RefKind::Tag => "tags",
    };
    Ok(format!("refs/{namespace}/{name}"))
}

/// The transport identity of a public hosted Git repository.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GitProvider {
    Github,
    Gitlab,
    Sourcehut,
    Https,
}

impl GitProvider {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Sourcehut => "sourcehut",
            Self::Https => "https",
        }
    }
}

/// A validated Git source of an automatic build.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FollowedGit {
    pub provider: GitProvider,
    /// Case-folded for GitHub and GitLab. For generic HTTPS, only the host
    /// is case-folded and the port and path identify the exact endpoint.
    pub repository: String,
    pub exact_ref: String,
    pub dir: Option<String>,
}

impl FollowedGit {
    /// Parse a repository without a revision. The branch or tag is a separate
    /// input so that a branch and a tag with the same name stay distinct.
    ///
    /// # Errors
    /// The source is outside the accepted hosted-flake grammar, carries a
    /// revision itself, or the branch or tag is invalid.
    pub fn parse(source: &str, kind: RefKind, name: &str) -> Result<Self, FlakeRefError> {
        let checked = check(source)?;
        let (base, query) = source.split_once('?').unwrap_or((source, ""));
        if checked.commit.is_some() || query.split('&').any(|part| part.starts_with("ref=")) {
            return Err(FlakeRefError::Invalid("repository without a revision"));
        }
        let (scheme, repository) = base.split_once(':').ok_or(FlakeRefError::Scheme)?;
        let (provider, repository) = match scheme {
            "github" | "gitlab" | "sourcehut" if repository.split('/').count() == 2 => match scheme
            {
                "github" => (GitProvider::Github, repository.to_ascii_lowercase()),
                "gitlab" => (GitProvider::Gitlab, repository.to_ascii_lowercase()),
                _ => (GitProvider::Sourcehut, repository.to_owned()),
            },
            "git+https" => {
                let (_, authority_and_path) =
                    base.split_once("://").ok_or(FlakeRefError::Scheme)?;
                let (authority, path) = authority_and_path
                    .split_once('/')
                    .ok_or(FlakeRefError::Invalid("path"))?;
                (
                    GitProvider::Https,
                    format!("{}/{path}", authority.to_ascii_lowercase()),
                )
            }
            _ => return Err(FlakeRefError::Invalid("repository without a revision")),
        };
        Ok(Self {
            provider,
            repository,
            exact_ref: exact_ref(kind, name)?,
            dir: checked.dir,
        })
    }

    /// HTTPS transport for the exact-ref probe.
    #[must_use]
    pub fn remote(&self) -> String {
        match self.provider {
            GitProvider::Github => format!("https://github.com/{}.git", self.repository),
            GitProvider::Gitlab => format!("https://gitlab.com/{}.git", self.repository),
            GitProvider::Sourcehut => format!("https://git.sr.ht/{}", self.repository),
            GitProvider::Https => format!("https://{}", self.repository),
        }
    }

    /// The flake reference for an already observed immutable commit.
    ///
    /// # Errors
    /// The observed commit is invalid or the pinned source exceeds the
    /// hosted-flake reference limit.
    pub fn pinned(&self, commit: &str) -> Result<String, FlakeRefError> {
        if !is_commit(commit) {
            return Err(FlakeRefError::Invalid("rev"));
        }
        let mut pinned = match self.provider {
            GitProvider::Https => {
                format!("git+{}?ref={}&rev={commit}", self.remote(), self.exact_ref)
            }
            provider => format!("{}:{}/{commit}", provider.as_str(), self.repository),
        };
        if let Some(dir) = &self.dir {
            pinned.push(if pinned.contains('?') { '&' } else { '?' });
            pinned.push_str("dir=");
            pinned.push_str(dir);
        }
        check(&pinned)?;
        Ok(pinned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "0123456789012345678901234567890123456789";

    #[test]
    fn shorthand_probes_and_immutable_builder_references() {
        for (source, remote, prefix) in [
            (
                "github:Owner/Repo",
                "https://github.com/owner/repo.git",
                "github:owner/repo",
            ),
            (
                "gitlab:Owner/Repo",
                "https://gitlab.com/owner/repo.git",
                "gitlab:owner/repo",
            ),
            (
                "sourcehut:~Owner/Repo",
                "https://git.sr.ht/~Owner/Repo",
                "sourcehut:~Owner/Repo",
            ),
        ] {
            let followed = FollowedGit::parse(
                &format!("{source}?dir=nixos/sub"),
                RefKind::Branch,
                "releases/current",
            )
            .unwrap();
            assert_eq!(followed.remote(), remote);
            assert_eq!(followed.exact_ref, "refs/heads/releases/current");
            assert_eq!(
                followed.pinned(COMMIT).unwrap(),
                format!("{prefix}/{COMMIT}?dir=nixos/sub")
            );
        }
    }

    #[test]
    fn opaque_transport_identity_preserves_port_path_and_suffix() {
        let followed = FollowedGit::parse(
            "git+https://Example.org:8443/Org/Repo.git?dir=flake",
            RefKind::Tag,
            "current",
        )
        .unwrap();
        assert_eq!(followed.remote(), "https://example.org:8443/Org/Repo.git");
        assert_eq!(
            followed.pinned(COMMIT).unwrap(),
            format!(
                "git+https://example.org:8443/Org/Repo.git?ref=refs/tags/current&rev={COMMIT}&dir=flake"
            )
        );
    }

    #[test]
    fn validates_source_and_separates_exact_branch_and_tag() {
        assert_ne!(
            exact_ref(RefKind::Tag, "release").unwrap(),
            exact_ref(RefKind::Branch, "release").unwrap()
        );
        for name in [
            "",
            "@",
            "release*",
            "one//two",
            "one/.two",
            "one.lock/two",
            "a..b",
        ] {
            assert!(exact_ref(RefKind::Branch, name).is_err(), "{name}");
        }
        for source in [
            "github:owner/repo/main",
            "git+https://example.org/repo?ref=main",
            "git+https://user@example.org/repo",
            "git+https://127.0.0.1/repo",
        ] {
            assert!(
                FollowedGit::parse(source, RefKind::Branch, "main").is_err(),
                "{source}"
            );
        }
    }
}
