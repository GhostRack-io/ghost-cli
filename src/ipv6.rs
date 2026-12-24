//! A machine's IPv6 prefixes (item 463), as `ghost provider host ipv6` and
//! `ghost admin gateways ipv6` name them.

use std::net::Ipv6Addr;

use anyhow::{Context, Result};
use ghostrack_client_api::{api::Endpoint, website::Ipv6PrefixView};
use uuid::Uuid;

use crate::ApiClient;

/// The ID of the prefix `text` names: the ID itself, or that of the listed
/// prefix the text names, in any spelling. `list` is the machine's
/// prefixes, and `machine` its kind ("host"), for the refusal.
/// # Errors
/// Returns an error if `text` is neither, if `list` fails, or if it names no
/// such prefix.
pub async fn ipv6_prefix_id<E>(api: &ApiClient, list: &E, text: &str, machine: &str) -> Result<Uuid>
where
    E: Endpoint<Response = Vec<Ipv6PrefixView>>,
{
    if let Ok(id) = text.parse::<Uuid>() {
        return Ok(id);
    }
    let wanted =
        ipv6_prefix(text).with_context(|| format!("{text} is no IPv6 prefix nor a prefix ID"))?;
    let prefixes: Vec<Ipv6PrefixView> = api.read(list, "").await?;
    prefixes
        .iter()
        .find(|listed| ipv6_prefix(&listed.prefix) == Some(wanted))
        .map(|listed| listed.id)
        .with_context(|| format!("the {machine} reports no prefix {text}"))
}

/// An IPv6 prefix written `ADDRESS/LENGTH`, its network address and length.
fn ipv6_prefix(text: &str) -> Option<(Ipv6Addr, u8)> {
    let (address, length) = text.split_once('/')?;
    let length: u8 = length.parse().ok().filter(|length| *length <= 128)?;
    let address: Ipv6Addr = address.parse().ok()?;
    let mask = u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0);
    Some((Ipv6Addr::from(u128::from(address) & mask), length))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_is_read_in_any_spelling() {
        let wanted = ipv6_prefix("2001:db8:1:2::/64");
        assert!(wanted.is_some());
        for text in ["2001:0DB8:0001:0002:0::/64", "2001:db8:1:2::7/64"] {
            assert_eq!(ipv6_prefix(text), wanted, "{text}");
        }
        assert_ne!(ipv6_prefix("2001:db8:1:2::/80"), wanted);
        for text in [
            "2001:db8::",
            "2001:db8::/129",
            "192.0.2.0/24",
            "prefix/64",
            "",
        ] {
            assert_eq!(ipv6_prefix(text), None, "{text}");
        }
    }
}
