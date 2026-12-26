use std::str::FromStr;

use anyhow::{Context as _, Result, bail, ensure};
use ghostrack_client_api::{
    api::{ChangeInstanceCloudBandwidth, ChangeInstanceGatewayBandwidth, GetInstance},
    hypervisor::HostMode,
    website::{
        ChangeGatewayBandwidthRequest, CloudBandwidthOffer, CloudBandwidthQuote,
        CloudBandwidthView, GatewayBandwidthChoiceView, GatewayBandwidthView, InstanceView,
    },
};
use serde_json::Value;

use crate::{
    ApiClient, IdempotencyArgs, InstanceReference, InstanceUse,
    pretty::{dollars, exact_dollars},
    resolve_instance, retried_by_id, to_value,
};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug)]
pub(crate) enum BandwidthSelection {
    Factor(u8),
    Mbit(u32),
}

impl FromStr for BandwidthSelection {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some(factor) = value.strip_suffix(['x', 'X']) {
            return match factor {
                "1" => Ok(Self::Factor(1)),
                "2" => Ok(Self::Factor(2)),
                "5" => Ok(Self::Factor(5)),
                "10" => Ok(Self::Factor(10)),
                _ => Err("use 1x, 2x, 5x or 10x for cloud bandwidth"),
            };
        }
        value
            .strip_suffix(['m', 'M'])
            .filter(|speed| speed.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|speed| speed.parse().ok())
            .filter(|&speed| speed > 0)
            .map(Self::Mbit)
            .ok_or("use 1x, 2x, 5x or 10x, or a positive whole Mbit/s rate such as 50M")
    }
}

pub(crate) async fn execute(
    api: &ApiClient,
    reference: &InstanceReference,
    selection: BandwidthSelection,
    yes: bool,
    mutation: &IdempotencyArgs,
) -> Result<Value> {
    let instance_id = resolve_instance(api, reference, InstanceUse::Change).await?;
    let instance: InstanceView = api.read(&GetInstance { instance_id }, "").await?;
    let mode = instance.host_mode.or(
        match (&instance.cloud_bandwidth, &instance.gateway_bandwidth) {
            (Some(_), None) => Some(HostMode::CloudRouted),
            (None, Some(_)) => Some(HostMode::HomeGateway),
            _ => None,
        },
    );
    match mode {
        Some(HostMode::CloudRouted) => {
            let view = instance
                .cloud_bandwidth
                .context("this instance has no available cloud bandwidth tier information")?;
            let Some(request) = cloud_bandwidth_request(&view, selection, yes)? else {
                return to_value(view);
            };
            to_value(
                api.write_retryable(
                    &ChangeInstanceCloudBandwidth { instance_id },
                    &request,
                    &retried_by_id(mutation.key(), reference, instance_id),
                )
                .await?,
            )
        }
        Some(HostMode::HomeGateway) => {
            let BandwidthSelection::Mbit(speed) = selection else {
                bail!(
                    "bandwidth multipliers are available only on cloud instances. Give an exact rate such as 50M."
                );
            };
            let view = instance.gateway_bandwidth.context(
                "this instance has no available gateway bandwidth tier information. An assigned shared gateway is required.",
            )?;
            let option = gateway_option_at_rate(&view, speed)?;
            if view.purchased_bandwidth_mbit == option.bandwidth_mbit {
                return to_value(view);
            }
            let request = confirm_gateway_option(option, yes, exact_dollars)?;
            to_value(
                api.write_retryable(
                    &ChangeInstanceGatewayBandwidth { instance_id },
                    &request,
                    &retried_by_id(mutation.key(), reference, instance_id),
                )
                .await?,
            )
        }
        Some(HostMode::Unknown) | None => {
            bail!("this instance has no available bandwidth tier information for a known host mode")
        }
    }
}

fn cloud_bandwidth_request(
    view: &CloudBandwidthView,
    selection: BandwidthSelection,
    yes: bool,
) -> Result<Option<CloudBandwidthQuote>> {
    let included = view
        .included_limit_mbit
        .or_else(|| (view.factor == 1).then_some(view.limit_mbit).flatten());
    let factor = match selection {
        BandwidthSelection::Factor(factor) => factor,
        BandwidthSelection::Mbit(speed) if included == Some(speed) => 1,
        BandwidthSelection::Mbit(speed) => view
            .options
            .iter()
            .find(|offer| offer.limit_mbit == speed)
            .map(|offer| offer.factor)
            .or_else(|| (view.limit_mbit == Some(speed)).then_some(view.factor))
            .with_context(|| format!("{speed} Mbit/s is unavailable on this instance"))?,
    };

    if let Some(pending) = view.pending_factor {
        if factor == pending {
            return Ok(None);
        }
        ensure!(
            factor == 1,
            "a {pending}x bandwidth change is pending. Give 1x to cancel it and select included bandwidth."
        );
    } else if factor == view.factor {
        return Ok(None);
    }

    if factor == 1 {
        ensure!(view.can_remove, "included bandwidth cannot be selected now");
        if !yes {
            let rate = included.map_or_else(String::new, |rate| format!(" ({rate} Mbit/s)"));
            let cancellation = view.pending_factor.map_or_else(String::new, |pending| {
                format!(" This cancels the pending {pending}x change.")
            });
            bail!(
                "Included bandwidth{rate} has no monthly surcharge.{cancellation} Give --yes to accept."
            );
        }
        return Ok(Some(CloudBandwidthQuote {
            factor,
            limit_mbit: None,
            extra_microusd_per_month: None,
        }));
    }

    let offer = view
        .options
        .iter()
        .find(|offer| offer.factor == factor)
        .with_context(|| format!("{factor}x bandwidth is unavailable on this instance"))?;
    if !yes {
        let reservation = if offer.extra_reservation_microusd > 0 {
            format!(
                " The additional balance reservation is {}.",
                exact_dollars(offer.extra_reservation_microusd)
            )
        } else {
            String::new()
        };
        bail!(
            "{factor}x bandwidth ({} Mbit/s) costs {} extra per month.{reservation} Give --yes to accept.",
            offer.limit_mbit,
            exact_dollars(offer.extra_microusd_per_month)
        );
    }
    Ok(Some(quoted_cloud_bandwidth(*offer)))
}

pub(crate) fn quoted_cloud_bandwidth(offer: CloudBandwidthOffer) -> CloudBandwidthQuote {
    CloudBandwidthQuote {
        factor: offer.factor,
        limit_mbit: Some(offer.limit_mbit),
        extra_microusd_per_month: Some(offer.extra_microusd_per_month),
    }
}

fn gateway_option_at_rate(
    view: &GatewayBandwidthView,
    speed: u32,
) -> Result<&GatewayBandwidthChoiceView> {
    let available = || view.options.iter().filter(|option| option.room);
    if let Some(option) = available()
        .filter(|option| option.limit_mbit == speed)
        .min_by_key(|option| {
            (
                option.total_base_microusd_per_month,
                option.bandwidth_mbit.is_some(),
            )
        })
    {
        return Ok(option);
    }
    let mut rates: Vec<_> = available().map(|option| option.limit_mbit).collect();
    rates.sort_unstable();
    rates.dedup();
    if rates.is_empty() {
        bail!("{speed} Mbit/s is unavailable. The gateway has no available bandwidth options.");
    }
    let rates: Vec<_> = rates.iter().map(u32::to_string).collect();
    bail!(
        "{speed} Mbit/s is unavailable. Available rates in Mbit/s: {}.",
        rates.join(", ")
    );
}

pub(crate) fn gateway_bandwidth_request(
    view: Option<&GatewayBandwidthView>,
    speed: &str,
    yes: bool,
) -> Result<ChangeGatewayBandwidthRequest> {
    let speed = if speed == "base" {
        None
    } else {
        Some(speed.parse::<u32>()?)
    };
    let option = view
        .and_then(|view| {
            view.options
                .iter()
                .find(|option| option.bandwidth_mbit == speed && option.room)
        })
        .context("this bandwidth option is unavailable")?;
    confirm_gateway_option(option, yes, dollars)
}

fn confirm_gateway_option(
    option: &GatewayBandwidthChoiceView,
    yes: bool,
    price_text: fn(u64) -> String,
) -> Result<ChangeGatewayBandwidthRequest> {
    ensure!(
        yes,
        "{} Mbit/s costs {} per month for the gateway. Give --yes to accept.",
        option.limit_mbit,
        price_text(option.total_base_microusd_per_month)
    );
    Ok(ChangeGatewayBandwidthRequest {
        bandwidth_mbit: option.bandwidth_mbit,
        total_base_microusd_per_month: option.total_base_microusd_per_month,
    })
}
