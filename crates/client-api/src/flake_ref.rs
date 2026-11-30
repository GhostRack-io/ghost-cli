//! The hosted flake references a remote NixOS build fetches:
//! public repositories only, named without credentials and on public host
//! names. `ghost` checks a reference before it sends it, for a clearer
//! message; the Nix app checks it again and its check is the one that holds.
//!
//! Accepted, each with an optional `?dir=SUBDIRECTORY`:
//!
//! - `github:OWNER/REPO[/REF]`
//! - `gitlab:OWNER/REPO[/REF]`
//! - `sourcehut:~OWNER/REPO[/REF]`
//! - `git+https://HOST/PATH[?ref=REF][&rev=REV]`
//!
//! A `REF` (or `rev`) of 40 lowercase hexadecimal digits is a commit.

/// The longest reference taken, in bytes.
pub const MAXIMUM_FLAKE_REF: usize = 1024;

/// A reference that passed [`check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlakeRef {
    /// The commit the reference names, when it names one.
    pub commit: Option<String>,
    /// The flake's subdirectory in the repository.
    pub dir: Option<String>,
}

/// Why a reference is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FlakeRefError {
    #[error("the flake reference is longer than 1,024 bytes")]
    TooLong,
    #[error("the flake reference has a space, a control or a non-ASCII character")]
    Character,
    #[error("the flake reference names a configuration (#); send it as the configuration")]
    Fragment,
    #[error("only github:, gitlab:, sourcehut: and git+https: flake references are accepted")]
    Scheme,
    #[error("a flake reference may not carry credentials")]
    Credentials,
    #[error("the flake reference's host must be a public domain name")]
    Host,
    #[error("the flake reference's parameter {0} is not accepted")]
    Parameter(String),
    #[error("the flake reference's {0} is invalid")]
    Invalid(&'static str),
}

/// Check `text` as a hosted flake reference.
///
/// # Errors
/// Any reference outside the accepted forms (see the module).
pub fn check(text: &str) -> Result<FlakeRef, FlakeRefError> {
    if text.len() > MAXIMUM_FLAKE_REF {
        return Err(FlakeRefError::TooLong);
    }
    if text.is_empty() {
        return Err(FlakeRefError::Scheme);
    }
    if !text.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(FlakeRefError::Character);
    }
    if text.contains('#') {
        return Err(FlakeRefError::Fragment);
    }
    // Percent-encoding could hide a host, a credential or a path segment.
    if text.contains('%') {
        return Err(FlakeRefError::Invalid("encoding (%)"));
    }
    let (body, query) = match text.split_once('?') {
        Some((body, query)) => (body, Some(query)),
        None => (text, None),
    };
    for (scheme, owner_prefix) in [("github:", ""), ("gitlab:", ""), ("sourcehut:", "~")] {
        if let Some(path) = body.strip_prefix(scheme) {
            let parameters = parameters(query, &["dir"])?;
            let commit = shorthand(path, owner_prefix)?;
            return Ok(FlakeRef {
                commit,
                dir: dir(&parameters)?,
            });
        }
    }
    if let Some(rest) = body.strip_prefix("git+https://") {
        if rest.contains('@') {
            return Err(FlakeRefError::Credentials);
        }
        let (authority, path) = rest.split_once('/').ok_or(FlakeRefError::Invalid("path"))?;
        authority_ok(authority)?;
        if !path
            .split('/')
            .all(|segment| name(segment, b"._~-") && segment != "." && segment != "..")
        {
            return Err(FlakeRefError::Invalid("path"));
        }
        let parameters = parameters(query, &["ref", "rev", "dir"])?;
        let commit = match find(&parameters, "rev") {
            Some(rev) if is_commit(rev) => Some(rev.to_owned()),
            Some(_) => return Err(FlakeRefError::Invalid("rev")),
            None => None,
        };
        if let Some(reference) = find(&parameters, "ref")
            && !git_ref(reference)
        {
            return Err(FlakeRefError::Invalid("ref"));
        }
        return Ok(FlakeRef {
            commit,
            dir: dir(&parameters)?,
        });
    }
    Err(FlakeRefError::Scheme)
}

/// Whether `text` is a commit: 40 lowercase hexadecimal digits.
#[must_use]
pub fn is_commit(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Split `text` (`REF#NAME`) into the reference and the configuration
/// named after `#`, if any. An empty name counts as none.
#[must_use]
pub fn split_configuration(text: &str) -> (&str, Option<&str>) {
    match text.split_once('#') {
        Some((reference, name)) if !name.is_empty() => (reference, Some(name)),
        Some((reference, _)) => (reference, None),
        None => (text, None),
    }
}

/// `OWNER/REPO[/REF]` of a shorthand reference: the commit, if `REF` is one.
fn shorthand(path: &str, owner_prefix: &str) -> Result<Option<String>, FlakeRefError> {
    let segments: Vec<&str> = path.split('/').collect();
    if !(2..=3).contains(&segments.len()) {
        return Err(FlakeRefError::Invalid("repository"));
    }
    let owner = segments[0]
        .strip_prefix(owner_prefix)
        .ok_or(FlakeRefError::Invalid("owner"))?;
    if !repository_name(owner) {
        return Err(FlakeRefError::Invalid("owner"));
    }
    if !repository_name(segments[1]) {
        return Err(FlakeRefError::Invalid("repository"));
    }
    match segments.get(2) {
        None => Ok(None),
        Some(reference) if is_commit(reference) => Ok(Some((*reference).to_owned())),
        Some(reference)
            if name(reference, b"._+-")
                && !reference.starts_with(['-', '.'])
                && !reference.contains("..")
                && reference.len() <= 255 =>
        {
            Ok(None)
        }
        Some(_) => Err(FlakeRefError::Invalid("ref")),
    }
}

fn repository_name(text: &str) -> bool {
    text.len() <= 100 && name(text, b"._-") && !text.starts_with(['-', '.'])
}

/// Non-empty, of ASCII letters, digits and `extra`.
fn name(text: &str, extra: &[u8]) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

/// A Git branch or tag name.
fn git_ref(text: &str) -> bool {
    text.len() <= 255
        && name(text, b"._/+-")
        && !text.starts_with(['-', '/', '.'])
        && !text.ends_with(['/', '.'])
        && !text.contains("..")
        && !text.contains("//")
}

/// `HOST[:PORT]`: a public domain name, not an IP literal, `localhost` or
/// a single label.
fn authority_ok(authority: &str) -> Result<(), FlakeRefError> {
    // An IPv6 literal.
    if authority.starts_with('[') {
        return Err(FlakeRefError::Host);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if let Some(port) = port
        && (port.is_empty()
            || port.len() > 5
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || !(1..=65_535).contains(&port.parse::<u32>().unwrap_or(0)))
    {
        return Err(FlakeRefError::Invalid("port"));
    }
    let host = host.to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |label: &&str| {
        (1..=63).contains(&label.len())
            && name(label, b"-")
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    if host.len() > 253
        || labels.len() < 2
        || !labels.iter().all(label_ok)
        // A last label of digits only is an IP address (`127.1`, `10.0.0.1`).
        || labels
            .last()
            .is_some_and(|label| label.bytes().all(|byte| byte.is_ascii_digit()))
        || labels.last() == Some(&"localhost")
    {
        return Err(FlakeRefError::Host);
    }
    Ok(())
}

/// The query's `key=value` pairs, each key among `allowed` and at most once.
fn parameters<'a>(
    query: Option<&'a str>,
    allowed: &[&str],
) -> Result<Vec<(&'a str, &'a str)>, FlakeRefError> {
    let Some(query) = query else {
        return Ok(Vec::new());
    };
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for pair in query.split('&') {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| FlakeRefError::Parameter(pair.to_owned()))?;
        if !allowed.contains(&key) || pairs.iter().any(|(seen, _)| *seen == key) {
            return Err(FlakeRefError::Parameter(key.to_owned()));
        }
        if value.is_empty() {
            return Err(FlakeRefError::Invalid("parameter"));
        }
        pairs.push((key, value));
    }
    Ok(pairs)
}

fn find<'a>(pairs: &[(&str, &'a str)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| *value)
}

/// `dir=`: relative segments of letters, digits, `.`, `_` and `-`.
fn dir(pairs: &[(&str, &str)]) -> Result<Option<String>, FlakeRefError> {
    let Some(value) = find(pairs, "dir") else {
        return Ok(None);
    };
    if value.len() > 255
        || !value
            .split('/')
            .all(|segment| name(segment, b"._-") && segment != "." && segment != "..")
    {
        return Err(FlakeRefError::Invalid("dir"));
    }
    Ok(Some(value.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn the_accepted_forms_pass() {
        for (text, commit, dir) in [
            ("github:org/repo", None, None),
            ("github:org/repo/main", None, None),
            ("github:NixOS/nixpkgs/nixos-26.11", None, None),
            (&format!("github:org/repo/{COMMIT}"), Some(COMMIT), None),
            ("github:org/repo?dir=hosts/web", None, Some("hosts/web")),
            ("gitlab:group/project/v1.2", None, None),
            ("sourcehut:~user/repo", None, None),
            (
                &format!("sourcehut:~user/repo/{COMMIT}"),
                Some(COMMIT),
                None,
            ),
            ("git+https://codeberg.org/user/repo", None, None),
            (
                "git+https://codeberg.org/user/repo.git?ref=main",
                None,
                None,
            ),
            (
                &format!("git+https://git.example.org:3000/a/b?ref=refs/heads/x&rev={COMMIT}"),
                Some(COMMIT),
                None,
            ),
            (
                "git+https://seed.radicle.example/z3gqcJUoA1n9HaHKufZs5FCSGazv5.git?dir=nix",
                None,
                Some("nix"),
            ),
        ] {
            assert_eq!(
                check(text),
                Ok(FlakeRef {
                    commit: commit.map(str::to_owned),
                    dir: dir.map(str::to_owned),
                }),
                "{text}"
            );
        }
    }

    #[test]
    fn every_other_reference_is_refused() {
        use FlakeRefError as E;
        let long = format!("github:org/{}", "a".repeat(MAXIMUM_FLAKE_REF));
        for (text, error) in [
            (long.as_str(), E::TooLong),
            ("", E::Scheme),
            ("github:org/repo\n", E::Character),
            ("github:org/re po", E::Character),
            ("github:org/repo#web", E::Fragment),
            ("path:/etc", E::Scheme),
            ("/home/user/flake", E::Scheme),
            ("file:///etc", E::Scheme),
            ("git+file:///srv/repo", E::Scheme),
            ("git+ssh://git@github.com/org/repo", E::Scheme),
            ("git+http://example.org/repo", E::Scheme),
            ("https://example.org/flake.tar.gz", E::Scheme),
            ("tarball+https://example.org/x.tar.gz", E::Scheme),
            ("nixpkgs", E::Scheme),
            ("flake:nixpkgs", E::Scheme),
            ("git+https://user:token@github.com/org/repo", E::Credentials),
            ("git+https://token@github.com/org/repo", E::Credentials),
            ("git+https://127.0.0.1/repo", E::Host),
            ("git+https://10.0.0.1:8080/repo", E::Host),
            ("git+https://127.1/repo", E::Host),
            ("git+https://[::1]/repo", E::Host),
            ("git+https://localhost/repo", E::Host),
            ("git+https://LOCALHOST/repo", E::Host),
            ("git+https://app.localhost/repo", E::Host),
            ("git+https://gitserver/repo", E::Host),
            ("git+https://0x7f000001/repo", E::Host),
            ("git+https://example.org:0/repo", E::Invalid("port")),
            (
                "git+https://example.org/%2e%2e/repo",
                E::Invalid("encoding (%)"),
            ),
            ("git+https://example.org", E::Invalid("path")),
            ("git+https://example.org/a/../b", E::Invalid("path")),
            ("git+https://example.org/a?rev=main", E::Invalid("rev")),
            ("git+https://example.org/a?ref=-x", E::Invalid("ref")),
            (
                "git+https://example.org/a?submodules=1",
                E::Parameter("submodules".into()),
            ),
            (
                "github:org/repo?host=internal.example",
                E::Parameter("host".into()),
            ),
            ("github:org/repo?ref=main", E::Parameter("ref".into())),
            ("github:org/repo?dir=a&dir=b", E::Parameter("dir".into())),
            ("github:org/repo?dir=../x", E::Invalid("dir")),
            ("github:org/repo?dir=", E::Invalid("parameter")),
            ("github:org", E::Invalid("repository")),
            ("github:org/repo/a/b", E::Invalid("repository")),
            ("github:-org/repo", E::Invalid("owner")),
            ("github:org/repo/..", E::Invalid("ref")),
            ("sourcehut:user/repo", E::Invalid("owner")),
        ] {
            assert_eq!(check(text), Err(error), "{text}");
        }
    }

    #[test]
    fn a_configuration_is_split_off_its_reference() {
        assert_eq!(
            split_configuration("github:o/r#web"),
            ("github:o/r", Some("web"))
        );
        assert_eq!(split_configuration("github:o/r#"), ("github:o/r", None));
        assert_eq!(split_configuration("github:o/r"), ("github:o/r", None));
        assert_eq!(split_configuration(".#web"), (".", Some("web")));
    }
}
