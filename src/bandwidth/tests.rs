use clap::Parser as _;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Cli, Terminal, execute, keys, render_result,
    tests::{
        account_command, canned_server, canned_server_recording_heads, listed_instance,
        request_lines,
    },
};

fn cloud_view(factor: u8, limit: u32, pending: Option<u8>) -> Value {
    json!({
        "factor": factor,
        "limit_mbit": limit,
        "included_limit_mbit": 50,
        "extra_microusd_per_month": 0,
        "host_limited": false,
        "pending_factor": pending,
        "can_remove": factor > 1 || pending.is_some(),
        "options": [
            {"factor": 2, "limit_mbit": 100, "extra_microusd_per_month": 2_340_000,
                "extra_reservation_microusd": 3_450_000},
            {"factor": 5, "limit_mbit": 250, "extra_microusd_per_month": 9_360_000,
                "extra_reservation_microusd": 0},
        ],
    })
}

fn gateway_option(bandwidth: Option<u32>, limit: u32, total: u64, room: bool) -> Value {
    json!({
        "bandwidth_mbit": bandwidth,
        "limit_mbit": limit,
        "total_base_microusd_per_month": total,
        "room": room,
    })
}

fn gateway_view(purchased: Option<u32>, options: &[Value]) -> Value {
    json!({
        "purchased_bandwidth_mbit": purchased,
        "options": options,
    })
}

#[test]
fn bandwidth_selection_is_parsed_before_authentication() {
    for speed in ["1x", "2X", "5x", "10X", "50M", "100m", "4294967295M"] {
        assert!(Cli::try_parse_from(["ghost", "instance", "set-bandwidth", "vm", speed]).is_ok());
    }
    for speed in [
        "0M",
        "0x",
        "3x",
        "02x",
        "-2M",
        "+2M",
        "2.5M",
        "2 m",
        "100",
        "base",
        "4294967296M",
    ] {
        let error = Cli::try_parse_from(["ghost", "instance", "set-bandwidth", "vm", "--", speed])
            .err()
            .unwrap();
        assert!(error.to_string().contains(speed), "{error}");
    }
    let help = Cli::try_parse_from(["ghost", "instance", "set-bandwidth", "--help"])
        .err()
        .unwrap()
        .to_string();
    for text in [
        "<INSTANCE> <BANDWIDTH>",
        "1x",
        "2x",
        "5x",
        "10x",
        "50M",
        "100M",
        "--yes",
    ] {
        assert!(help.contains(text), "{help}");
    }
}

#[tokio::test]
async fn a_cloud_bandwidth_purchase_submits_the_quote_and_shows_pending_status() {
    let directory = tempfile::tempdir().unwrap();
    let seed = directory.path().join("account.seed");
    keys::generate_seed(&seed).unwrap();
    let id = Uuid::now_v7();
    let listed = listed_instance(id, "vm", "running", 1);
    let mut instance = listed.clone();
    instance["host_mode"] = json!("cloud_routed");
    instance["cloud_bandwidth"] = cloud_view(5, 100, None);
    instance["cloud_bandwidth"]["host_limited"] = json!(true);
    instance["cloud_bandwidth"]["options"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    instance["cloud_bandwidth"]["options"][0]["extra_microusd_per_month"] = json!(2_341_234);
    instance["cloud_bandwidth"]["options"][0]["extra_reservation_microusd"] = json!(3_455_678);
    instance["bandwidth_limits"] = json!({"normal_mbit": 50, "renter_mbit": 25});
    let mut answer = instance["cloud_bandwidth"].clone();
    answer["pending_factor"] = json!(2);
    let (url, requests, heads) = canned_server_recording_heads(vec![
        (200, String::new(), json!([listed]).to_string()),
        (200, String::new(), instance.to_string()),
        (200, String::new(), json!([listed]).to_string()),
        (200, String::new(), instance.to_string()),
        (200, String::new(), answer.to_string()),
    ])
    .await;
    let command = |args: &[&str]| account_command(&url, &seed, args);
    let preview = command(&["instance", "set-bandwidth", "vm", "100M"]);
    let error = execute(&preview).await.unwrap_err().to_string();
    for text in [
        "100 Mbit/s",
        "$2.341234 extra per month",
        "$3.455678",
        "--yes",
    ] {
        assert!(error.contains(text), "{error}");
    }
    let detail_path = format!("GET /v1/instances/{id}");
    assert_eq!(
        request_lines(&requests),
        ["GET /v1/instances", &detail_path]
    );

    let approved = command(&[
        "instance",
        "set-bandwidth",
        "vm",
        "2X",
        "--yes",
        "--idempotency-key",
        "cloud-bandwidth-key",
    ]);
    let result = execute(&approved).await.unwrap();
    assert_eq!(result, answer);
    let lines = request_lines(&requests);
    assert_eq!(
        lines[2..],
        [
            "GET /v1/instances",
            &detail_path,
            &format!("POST /api/mut/v1/instances/{id}/cloud-bandwidth")
        ]
    );
    let request: Value = serde_json::from_slice(&requests.lock().unwrap()[4].1).unwrap();
    assert_eq!(
        request,
        json!({"factor": 2, "limit_mbit": 100, "extra_microusd_per_month": 2_341_234})
    );
    assert!(
        heads.lock().unwrap()[4]
            .to_ascii_lowercase()
            .contains("idempotency-key: cloud-bandwidth-key")
    );
    let shown = render_result(&approved, &result, Terminal::plain());
    assert!(
        shown
            .lines()
            .any(|line| line.split_whitespace().eq(["pending_factor", "2"])),
        "{shown}"
    );
    for flag in ["--json", "--compact"] {
        let cli = command(&[flag, "instance", "set-bandwidth", "vm", "2x", "--yes"]);
        let shown = render_result(&cli, &result, Terminal::plain());
        assert_eq!(
            serde_json::from_str::<Value>(&shown).unwrap()["pending_factor"],
            2
        );
    }
}

#[tokio::test]
async fn pending_and_unavailable_cloud_bandwidth_follow_the_current_view() {
    let directory = tempfile::tempdir().unwrap();
    let seed = directory.path().join("account.seed");
    keys::generate_seed(&seed).unwrap();
    let id = Uuid::now_v7();
    let id_arg = id.to_string();
    let pending = cloud_view(2, 100, Some(5));
    let mut old_included = cloud_view(1, 50, None);
    old_included
        .as_object_mut()
        .unwrap()
        .remove("included_limit_mbit");
    let mut old_capped = cloud_view(5, 180, None);
    old_capped
        .as_object_mut()
        .unwrap()
        .remove("included_limit_mbit");
    old_capped["host_limited"] = json!(true);
    let mut no_removal = pending.clone();
    no_removal["can_remove"] = json!(false);
    for (view, speed, yes, error) in [
        (&pending, "5x", true, None),
        (&pending, "250M", true, None),
        (
            &pending,
            "2x",
            true,
            Some("a 5x bandwidth change is pending"),
        ),
        (
            &pending,
            "100M",
            true,
            Some("a 5x bandwidth change is pending"),
        ),
        (&pending, "1x", false, Some("cancels the pending 5x change")),
        (
            &no_removal,
            "1x",
            true,
            Some("included bandwidth cannot be selected"),
        ),
        (&old_included, "50M", false, None),
        (&old_included, "25M", true, Some("25 Mbit/s is unavailable")),
        (&old_capped, "180M", true, None),
        (&old_capped, "50M", true, Some("50 Mbit/s is unavailable")),
        (
            &old_capped,
            "10x",
            true,
            Some("10x bandwidth is unavailable"),
        ),
    ] {
        let mut instance = listed_instance(id, "vm", "running", 1);
        instance["cloud_bandwidth"] = view.clone(); // Older server omits host_mode.
        instance["bandwidth_limits"] = json!({"normal_mbit": 50, "renter_mbit": 25});
        let (url, requests) = canned_server(vec![(200, instance.to_string())]).await;
        let mut arguments = vec!["instance", "set-bandwidth", &id_arg, speed];
        if yes {
            arguments.push("--yes");
        }
        let result = execute(&account_command(&url, &seed, &arguments)).await;
        if let Some(error) = error {
            let shown = result.unwrap_err().to_string();
            assert!(shown.contains(error), "{shown}");
        } else {
            assert_eq!(result.unwrap(), *view);
        }
        assert_eq!(
            request_lines(&requests),
            [format!("GET /v1/instances/{id}")]
        );
    }
}

#[tokio::test]
async fn a_cloud_bandwidth_downgrade_sends_only_the_included_factor() {
    let directory = tempfile::tempdir().unwrap();
    let seed = directory.path().join("account.seed");
    keys::generate_seed(&seed).unwrap();
    let id = Uuid::now_v7();
    let mut instance = listed_instance(id, "vm", "running", 1);
    let mut pending = cloud_view(2, 100, Some(5));
    pending["options"][0]["limit_mbit"] = json!(50);
    instance["cloud_bandwidth"] = pending;
    let answer = cloud_view(1, 50, None);
    let (url, requests) =
        canned_server(vec![(200, instance.to_string()), (200, answer.to_string())]).await;
    let command = account_command(
        &url,
        &seed,
        &["instance", "set-bandwidth", &id.to_string(), "50M", "--yes"],
    );
    assert_eq!(execute(&command).await.unwrap(), answer);
    assert_eq!(
        request_lines(&requests),
        [
            format!("GET /v1/instances/{id}"),
            format!("POST /api/mut/v1/instances/{id}/cloud-bandwidth")
        ]
    );
    let request: Value = serde_json::from_slice(&requests.lock().unwrap()[1].1).unwrap();
    assert_eq!(request, json!({"factor": 1}));
}

#[tokio::test]
async fn bandwidth_write_failures_keep_stale_quotes_and_named_retry_hints_distinct() {
    let directory = tempfile::tempdir().unwrap();
    let seed = directory.path().join("account.seed");
    keys::generate_seed(&seed).unwrap();
    let id = Uuid::now_v7();
    let instance = listed_instance(id, "vm", "running", 1);
    let mut detail = instance.clone();
    detail["cloud_bandwidth"] = cloud_view(1, 50, None);
    for (status, response) in [
        (
            400,
            json!({"code": "invalid_request", "message": "the cloud bandwidth offer has changed"}),
        ),
        (
            500,
            json!({"code": "internal", "message": "Unknown outcome"}),
        ),
    ] {
        let (url, requests) = canned_server(vec![
            (200, json!([instance]).to_string()),
            (200, detail.to_string()),
            (status, response.to_string()),
        ])
        .await;
        let command = account_command(
            &url,
            &seed,
            &[
                "instance",
                "set-bandwidth",
                "vm",
                "100M",
                "--yes",
                "--idempotency-key",
                "cloud-bandwidth-key",
            ],
        );
        let error = format!("{:#}", execute(&command).await.unwrap_err());
        if status == 400 {
            assert!(
                error.contains("the cloud bandwidth offer has changed"),
                "{error}"
            );
            assert!(!error.contains("may be retried"), "{error}");
        } else {
            assert!(
                error.contains(&format!("the ID {id} in place of the name vm")),
                "{error}"
            );
            assert!(
                error.contains("--idempotency-key cloud-bandwidth-key"),
                "{error}"
            );
        }
        assert_eq!(
            request_lines(&requests),
            [
                "GET /v1/instances".to_owned(),
                format!("GET /v1/instances/{id}"),
                format!("POST /api/mut/v1/instances/{id}/cloud-bandwidth")
            ]
        );
    }
}

#[tokio::test]
async fn home_bandwidth_uses_the_cheapest_available_exact_rate() {
    let directory = tempfile::tempdir().unwrap();
    let seed = directory.path().join("account.seed");
    keys::generate_seed(&seed).unwrap();
    let id = Uuid::now_v7();
    let id_arg = id.to_string();
    let mut instance = listed_instance(id, "vm", "running", 1);
    instance["host_mode"] = json!("home_gateway");
    instance["cloud_bandwidth"] = cloud_view(1, 50, None); // Explicit mode wins.

    let base = gateway_option(None, 20, 3_200_000, true);
    let paid_200 = gateway_option(Some(200), 200, 4_200_003, true);
    let capped_to_200 = gateway_view(
        Some(500),
        &[
            base.clone(),
            paid_200.clone(),
            gateway_option(Some(500), 200, 5_100_000, true),
        ],
    );
    let unavailable_upgrade = gateway_view(
        Some(200),
        &[
            base.clone(),
            paid_200.clone(),
            gateway_option(Some(500), 500, 5_100_000, false),
        ],
    );

    for (view, speed, yes, error) in [
        (&capped_to_200, "2x", true, "available only on cloud"),
        (
            &unavailable_upgrade,
            "500M",
            true,
            "500 Mbit/s is unavailable. Available rates in Mbit/s: 20, 200.",
        ),
        (
            &capped_to_200,
            "200M",
            false,
            "200 Mbit/s costs $4.200003 per month for the gateway. Give --yes",
        ),
    ] {
        instance["gateway_bandwidth"] = view.clone();
        let (url, requests) = canned_server(vec![(200, instance.to_string())]).await;
        let mut args = vec!["instance", "set-bandwidth", &id_arg, speed];
        if yes {
            args.push("--yes");
        }
        let shown = execute(&account_command(&url, &seed, &args))
            .await
            .unwrap_err()
            .to_string();
        assert!(shown.contains(error), "{shown}");
        assert_eq!(
            request_lines(&requests),
            [format!("GET /v1/instances/{id}")]
        );
    }

    let capped_to_150 = gateway_view(
        Some(500),
        &[
            base.clone(),
            gateway_option(Some(500), 150, 5_100_000, true),
        ],
    );
    instance["gateway_bandwidth"] = capped_to_150.clone();
    let (url, requests) = canned_server(vec![(200, instance.to_string())]).await;
    let unchanged = account_command(&url, &seed, &["instance", "set-bandwidth", &id_arg, "150M"]);
    assert_eq!(execute(&unchanged).await.unwrap(), capped_to_150);
    assert_eq!(
        request_lines(&requests),
        [format!("GET /v1/instances/{id}")]
    );

    let capped_to_base = gateway_view(
        Some(500),
        &[base.clone(), gateway_option(Some(500), 20, 3_200_000, true)],
    );
    for (view, speed, bandwidth_mbit, total, answer) in [
        (
            capped_to_200,
            "200m",
            Some(200),
            4_200_003,
            gateway_view(Some(200), &[base.clone(), paid_200]),
        ),
        (
            capped_to_base,
            "20M",
            None,
            3_200_000,
            gateway_view(None, &[base]),
        ),
    ] {
        instance["gateway_bandwidth"] = view;
        let mut refreshed = instance.clone();
        refreshed.as_object_mut().unwrap().remove("host_mode");
        refreshed.as_object_mut().unwrap().remove("cloud_bandwidth");
        refreshed["gateway_bandwidth"] = answer.clone();
        let (url, requests) = canned_server(vec![
            (200, instance.to_string()),
            (200, answer.to_string()),
            (200, refreshed.to_string()),
        ])
        .await;
        let approved = account_command(
            &url,
            &seed,
            &["instance", "set-bandwidth", &id_arg, speed, "--yes"],
        );
        assert_eq!(execute(&approved).await.unwrap(), answer);
        let repeat = account_command(&url, &seed, &["instance", "set-bandwidth", &id_arg, speed]);
        assert_eq!(execute(&repeat).await.unwrap(), answer);
        assert_eq!(
            request_lines(&requests),
            [
                format!("GET /v1/instances/{id}"),
                format!("POST /api/mut/v1/instances/{id}/gateway-bandwidth"),
                format!("GET /v1/instances/{id}")
            ]
        );
        let request: Value = serde_json::from_slice(&requests.lock().unwrap()[1].1).unwrap();
        assert_eq!(
            request,
            json!({"bandwidth_mbit": bandwidth_mbit, "total_base_microusd_per_month": total})
        );
    }
}

#[tokio::test]
async fn instance_bandwidth_requires_unambiguous_tier_information() {
    let directory = tempfile::tempdir().unwrap();
    let seed = directory.path().join("account.seed");
    keys::generate_seed(&seed).unwrap();
    let id = Uuid::now_v7();
    for (mode, cloud, home, error) in [
        (None, false, false, "for a known host mode"),
        (None, true, true, "for a known host mode"),
        (Some("new_mode"), true, false, "for a known host mode"),
        (
            Some("cloud_routed"),
            false,
            true,
            "no available cloud bandwidth tier information",
        ),
        (
            Some("home_gateway"),
            true,
            false,
            "An assigned shared gateway is required",
        ),
    ] {
        let mut instance = listed_instance(id, "vm", "running", 1);
        if let Some(mode) = mode {
            instance["host_mode"] = json!(mode);
        }
        if cloud {
            instance["cloud_bandwidth"] = cloud_view(1, 50, None);
        }
        if home {
            instance["gateway_bandwidth"] =
                gateway_view(None, &[gateway_option(None, 20, 3_200_000, true)]);
        }
        let (url, requests) = canned_server(vec![(200, instance.to_string())]).await;
        let command = account_command(
            &url,
            &seed,
            &["instance", "set-bandwidth", &id.to_string(), "50M", "--yes"],
        );
        let shown = execute(&command).await.unwrap_err().to_string();
        assert!(shown.contains(error), "{shown}");
        assert_eq!(
            request_lines(&requests),
            [format!("GET /v1/instances/{id}")]
        );
    }
}

#[tokio::test]
async fn legacy_gateway_bandwidth_accepts_raw_purchased_rates_and_base() {
    let directory = tempfile::tempdir().unwrap();
    let seed = directory.path().join("account.seed");
    keys::generate_seed(&seed).unwrap();
    let id = Uuid::now_v7();
    let base = gateway_option(None, 20, 3_200_003, true);
    let paid_200 = gateway_option(Some(200), 200, 4_200_003, true);
    let paid_500 = gateway_option(Some(500), 500, 5_100_000, true);
    let options = [base.clone(), paid_200, paid_500];
    let mut instance = listed_instance(id, "vm", "running", 1);
    instance["gateway_bandwidth"] = gateway_view(
        Some(500),
        &[base, gateway_option(Some(500), 150, 5_100_000, true)],
    );
    let vpn = json!({
        "id": id, "name": "vpn", "tier": "shared_ip", "location": "eu-fra",
        "location_name": "Frankfurt", "state": "ready", "created_at": chrono::Utc::now(),
        "device_public_key": "", "tracked_connections": 100, "incoming_allowed": false,
        "gateway_bandwidth": gateway_view(Some(500), &options),
    });
    for (family, get, detail, speed, purchased, total, confirmation, answer) in [
        (
            "instance",
            format!("/v1/instances/{id}"),
            &instance,
            "base",
            None,
            3_200_003,
            "20 Mbit/s costs $3.20 per month",
            gateway_view(None, &options[..1]),
        ),
        (
            "vpn",
            format!("/v1/vpn/connections/{id}"),
            &vpn,
            "200",
            Some(200),
            4_200_003,
            "200 Mbit/s costs $4.20 per month",
            gateway_view(Some(200), &options),
        ),
    ] {
        let (url, requests) = canned_server(vec![
            (200, detail.to_string()),
            (200, detail.to_string()),
            (200, answer.to_string()),
        ])
        .await;
        let preview = account_command(
            &url,
            &seed,
            &[family, "gateway-bandwidth", &id.to_string(), speed],
        );
        let error = execute(&preview).await.unwrap_err().to_string();
        assert!(error.contains(confirmation), "{error}");
        assert_eq!(request_lines(&requests), [format!("GET {get}")]);
        let command = account_command(
            &url,
            &seed,
            &[family, "gateway-bandwidth", &id.to_string(), speed, "--yes"],
        );
        assert_eq!(execute(&command).await.unwrap(), answer);
        assert_eq!(
            request_lines(&requests),
            [
                format!("GET {get}"),
                format!("GET {get}"),
                format!("POST /api/mut{get}/gateway-bandwidth")
            ]
        );
        let request: Value = serde_json::from_slice(&requests.lock().unwrap()[2].1).unwrap();
        assert_eq!(
            request,
            json!({"bandwidth_mbit": purchased, "total_base_microusd_per_month": total})
        );
    }
}
