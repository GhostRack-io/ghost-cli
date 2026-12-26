//! The flags that say where and for how long a builder is leased (item 402),
//! shared by `ghost builder`, `ghost nixos` and `ghost radicle-ci`.

use std::time::Duration;

use anyhow::{Result, bail};
use clap::Args;
use ghostrack_client_api::{
    api::ListOfferings,
    website::{BuilderPlace, OfferingView},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    ApiClient, ProviderReference,
    api::{append_words, is_transient},
    parse_provider,
};

/// The longest lease, 12 hours.
const MAXIMUM_SECONDS: u32 = 43_200;
/// The refusal of a filter no builder matches now.
const NO_MATCHING_OFFERING: &str = "no_matching_offering";

/// Which providers' builders a lease may run on, and where, for that one
/// lease and never saved.
#[derive(Args, Clone, Default)]
pub(crate) struct LeaseFilterArgs {
    /// Only a builder from this provider, by its alias such as gh-abcdefgh or
    /// its ID. Repeat it, or use commas, for more.
    #[arg(
        long = "provider",
        value_name = "PROVIDER",
        value_delimiter = ',',
        value_parser = parse_provider
    )]
    pub providers: Vec<ProviderReference>,
    /// Only a builder there: a location code such as eu-fra, a country code
    /// such as DE, or africa, antarctica, asia, europe (or EU),
    /// north-america, oceania or south-america. NA, SA, AF and AS are
    /// countries. Repeat it, or use commas, for more.
    #[arg(long = "location", value_name = "PLACE", value_delimiter = ',')]
    pub locations: Vec<BuilderPlace>,
}

impl LeaseFilterArgs {
    /// Add the filters that are given to a lease's request `body`, and answer
    /// the providers' IDs. Without flags the body stays as it is.
    /// `as_account` is whether an alias may also be found among the private
    /// offerings the account's signature shows.
    pub(crate) async fn add_to(
        &self,
        api: &ApiClient,
        as_account: bool,
        body: &mut Value,
    ) -> Result<Vec<Uuid>> {
        let providers = resolve_providers(api, &self.providers, as_account).await?;
        if !providers.is_empty() {
            body["providers"] = json!(providers);
        }
        if !self.locations.is_empty() {
            body["locations"] = json!(self.locations);
        }
        Ok(providers)
    }

    /// `error`, with a word about the continent meant when a refused filter
    /// named a country that is also a continent's code.
    pub(crate) fn explain(&self, error: anyhow::Error) -> anyhow::Error {
        let hints: Vec<String> = self
            .locations
            .iter()
            .filter_map(|place| {
                let BuilderPlace::Country(code) = place else {
                    return None;
                };
                let continent = match code.as_str() {
                    "NA" => "north-america",
                    "SA" => "south-america",
                    "AF" => "africa",
                    "AS" => "asia",
                    _ => return None,
                };
                Some(format!("; for the continent, use {continent}"))
            })
            .collect();
        append_words(error, NO_MATCHING_OFFERING, &hints.concat())
    }
}

/// The offerings the catalog finds by the provider `alias`, and its ID, which
/// is known only from them.
pub(crate) async fn alias_offerings(
    api: &ApiClient,
    alias: &str,
    as_account: bool,
) -> Result<(Uuid, Vec<OfferingView>)> {
    // With any address (`ip=any`) and kind, so none that only has a shared IP
    // is missing.
    let query = format!("provider={alias}&ip=any&kind=any");
    let offerings: Vec<OfferingView> = if as_account {
        api.read_as_account(&ListOfferings, &query).await?
    } else {
        api.read(&ListOfferings, &query).await?
    };
    let Some(provider_id) = offerings.first().map(|offering| offering.provider_id) else {
        bail!("provider {alias} lists no offerings now; name it by its provider ID");
    };
    Ok((provider_id, offerings))
}

/// The IDs of `providers`: an ID as it is, an alias looked up.
pub(crate) async fn resolve_providers(
    api: &ApiClient,
    providers: &[ProviderReference],
    as_account: bool,
) -> Result<Vec<Uuid>> {
    let mut ids = Vec::with_capacity(providers.len());
    for provider in providers {
        ids.push(match provider {
            ProviderReference::Id(id) => *id,
            ProviderReference::Alias(alias) => alias_offerings(api, alias, as_account).await?.0,
        });
    }
    Ok(ids)
}

/// `app`'s trusted providers at `path`, or a new list: `ghost nixos providers`
/// and `ghost radicle-ci providers`.
pub(crate) async fn trusted_providers(
    api: &ApiClient,
    app: &str,
    path: &str,
    set: Option<&[ProviderReference]>,
    clear: bool,
) -> Result<Value> {
    let list = if clear { Some(&[][..]) } else { set };
    let Some(list) = list else {
        return api.app(app, "GET", path, None, None).await;
    };
    let body = json!({ "trusted_providers": resolve_providers(api, list, true).await? });
    let key = crate::fresh_idempotency_key();
    for delay in [1, 2] {
        match api.app(app, "PUT", path, Some(&body), Some(&key)).await {
            Err(error) if is_transient(&error) => {
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
            result => return result,
        }
    }
    api.app(app, "PUT", path, Some(&body), Some(&key)).await
}

/// A time limit in seconds: `90s`, `15m`, `2h`, or minutes without a unit, at
/// most 12 hours.
pub(crate) fn parse_time_limit(text: &str) -> Result<u32, String> {
    let (digits, unit) = match text.as_bytes().last() {
        Some(b's') => (&text[..text.len() - 1], 1),
        Some(b'm') => (&text[..text.len() - 1], 60),
        Some(b'h') => (&text[..text.len() - 1], 3600),
        _ => (text, 60),
    };
    digits
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| digits.parse::<u32>().ok())
        .flatten()
        .and_then(|number| number.checked_mul(unit))
        .filter(|seconds| (1..=MAXIMUM_SECONDS).contains(seconds))
        .ok_or_else(|| "use a time such as 90s, 15m or 2h, at most 12h".to_owned())
}

/// [`parse_time_limit`] of a build's or a run's limit: a minute at least.
pub(crate) fn parse_build_time_limit(text: &str) -> Result<u32, String> {
    let seconds = parse_time_limit(text)?;
    if seconds < 60 {
        return Err("use at least 60s".to_owned());
    }
    Ok(seconds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{api::status_error, tests::canned_server};

    #[test]
    fn a_time_limit_takes_units_or_minutes() {
        for (text, seconds) in [
            ("90s", 90),
            ("15m", 900),
            ("2h", 7_200),
            ("90", 5_400),
            ("12h", 43_200),
            ("1s", 1),
        ] {
            assert_eq!(parse_time_limit(text), Ok(seconds), "{text}");
        }
        for text in [
            "", "0", "0s", "13h", "43201s", "h", "-1", "+1", "1d", "1.5h",
        ] {
            assert!(parse_time_limit(text).is_err(), "{text}");
        }
        assert_eq!(parse_build_time_limit("60s"), Ok(60));
        assert!(parse_build_time_limit("59s").is_err());
    }

    #[test]
    fn a_refused_country_code_names_the_continent() {
        let filter = |text: &str| LeaseFilterArgs {
            providers: Vec::new(),
            locations: vec![text.parse().unwrap()],
        };
        let refused = |code: &str| {
            status_error(
                reqwest::StatusCode::BAD_REQUEST,
                Some(code.to_owned()),
                None,
                None,
                "refused".to_owned(),
            )
        };
        assert_eq!(
            filter("na")
                .explain(refused(NO_MATCHING_OFFERING))
                .to_string(),
            "refused; for the continent, use north-america"
        );
        assert_eq!(
            filter("DE")
                .explain(refused(NO_MATCHING_OFFERING))
                .to_string(),
            "refused"
        );
        assert_eq!(
            filter("as").explain(refused("forbidden")).to_string(),
            "refused"
        );
    }

    #[tokio::test]
    async fn filters_are_sent_only_when_given() {
        let api = ApiClient::new("http://127.0.0.1:1", None).unwrap();
        let mut body = json!({"tier": "4k"});
        let none = LeaseFilterArgs::default();
        assert!(
            none.add_to(&api, false, &mut body)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(body, json!({"tier": "4k"}));
        let id = Uuid::from_u128(5);
        let both = LeaseFilterArgs {
            providers: vec![ProviderReference::Id(id)],
            locations: vec!["eu".parse().unwrap(), "de".parse().unwrap()],
        };
        both.add_to(&api, false, &mut body).await.unwrap();
        assert_eq!(
            body,
            json!({"tier": "4k", "providers": [id], "locations": ["europe", "DE"]})
        );
    }

    #[tokio::test]
    async fn an_alias_with_nothing_on_sale_asks_for_the_id() {
        let (url, received) = canned_server(vec![(200, "[]".to_owned())]).await;
        let api = ApiClient::new(&url, None).unwrap();
        let alias = [ProviderReference::Alias("gh-abcdefgh".to_owned())];
        let error = resolve_providers(&api, &alias, false).await.unwrap_err();
        assert!(error.to_string().contains("provider ID"), "{error}");
        assert_eq!(
            received.lock().unwrap()[0].0,
            "GET /v1/catalog/offerings?provider=gh-abcdefgh&ip=any&kind=any HTTP/1.1"
        );
    }
}
