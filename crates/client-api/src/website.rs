use crate::compatibility::{known, known_option};
use crate::hypervisor::{
    CpuTier, DriveKind, GuestFirmware, GuestInitializationStatus, HostMode, ImageCacheState,
    PowerState, RestartPolicy, StorageBackend, StorageDeviceInventory,
};
use crate::root_disk::{
    RootDiskAdjustment, RootDiskOption, RootDiskRate, instance_balance_reservation_microusd,
    minimum_root_disk,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActivateAccountRequest {
    pub authentication_public_key: String,
    pub billing_public_key: String,
    pub recovery_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_website_login: Option<InitialWebsiteLoginRequest>,
}

/// The browser-generated website login requested for a new account.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InitialWebsiteLoginRequest {
    pub account_alias: String,
    pub public_key: String,
}

/// A trial claim, made (`CreateTrialClaim`): the browser opens
/// `claim_url` before `expires_at` to sign in with GitHub, and the client
/// polls the claim (`GetTrialClaim`) for the account it creates.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TrialClaimView {
    /// 128 random bits, base64url: the claim's only name, spent once.
    pub claim_id: String,
    pub claim_url: String,
    pub expires_at: DateTime<Utc>,
}

/// Where a trial claim stands.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrialClaimStatus {
    /// Waiting for the GitHub sign-in, or for GitHub's answer.
    Pending,
    /// The account was created.
    Created,
    /// The GitHub account was linked to the account (a link's claim).
    Linked,
    /// The claim was refused, for `reason`.
    Refused,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// What became of a trial claim (`GetTrialClaim`, and the answer of the
/// GitHub sign-in's return, `CompleteTrialClaim`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TrialClaimStatusView {
    #[serde(deserialize_with = "known")]
    pub status: TrialClaimStatus,
    /// The account created, once it is; for a link's claim, from the
    /// start, the account it links to, which the claim's page names before
    /// the sign-in.
    #[serde(default)]
    pub account_alias: Option<String>,
    /// Why the claim was refused, when it was.
    #[serde(default)]
    pub reason: Option<String>,
    pub expires_at: DateTime<Utc>,
    /// GitHub's sign-in URL for the claim while it waits. Open `claim_url`
    /// to confirm the claim's purpose before signing in.
    #[serde(default)]
    pub authorize_url: Option<String>,
    /// What the GitHub sign-in is for: a new account, or a link to one. A
    /// backend older than the link answers none: a sign-up.
    #[serde(default, deserialize_with = "known")]
    pub purpose: GithubClaimPurpose,
    /// Whether the trial credit came with it: for a sign-up or a link only
    /// when trials are open and the GitHub account qualifies (old enough,
    /// never given the credit). A sign-up without it still creates the
    /// account, with a $0 balance.
    #[serde(default)]
    pub trial_credit: bool,
    /// Why a sign-up that created the account, or a link, came without the trial credit (trials
    /// closed, the GitHub account too young or given the credit before, the platform's credits of
    /// the hour all given), as a phrase. None otherwise, for a link to an account that had a trial,
    /// and from older backends that do not report the reason.
    #[serde(default)]
    pub trial_credit_refusal: Option<String>,
    /// The login name of the GitHub account the claim created the account
    /// with or linked, as GitHub named it at the sign-in, once it did: a
    /// claim's link is a bearer link, and its owner reads here whose GitHub
    /// account completed it. A backend older than the link answers none.
    #[serde(default)]
    pub github_login: Option<String>,
}

/// What the GitHub sign-in's return made of a claim (`CompleteTrialClaim`,
/// the website's own route): the claim as `GetTrialClaim` reads it and,
/// when this return created the account (a sign-up's claim), a website
/// session for it, which the website sets as a GitHub login's: the browser
/// that comes back from GitHub has just proved the GitHub account the new
/// account is linked to. A link's claim, a claim spent before and a backend
/// older than the session answer none. `GetTrialClaim` and
/// `GetGithubClaim`, which the clients poll, never carry it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CompletedTrialClaimView {
    #[serde(flatten)]
    pub claim: TrialClaimStatusView,
    #[serde(default)]
    pub session: Option<RedeemLoginGrantResponse>,
}

/// What a GitHub sign-in's claim is for.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubClaimPurpose {
    /// A new account, made at sign-in.
    #[default]
    Signup,
    /// A link of the GitHub account to the account whose owner key signed
    /// the claim (`CreateGithubLink`).
    Link,
    /// A purpose of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// The GitHub account linked to the account (`GetAccount`): its login name
/// as last seen, and when it was linked.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountGithubView {
    pub login: String,
    pub linked_at: DateTime<Utc>,
}

/// What unlinking GitHub did (`UnlinkGithub`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GithubUnlinked {
    /// Whether a GitHub account was linked and is unlinked now; false when
    /// none was.
    pub unlinked: bool,
    /// The website sessions a GitHub login began, which end with it.
    pub ended_sessions: u32,
}

/// A credit link (backlog item 294 of the platform) as the sign-up page
/// reads it (`GetCreditLink`, public):
/// the credit it gives and whether it may be redeemed now.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct CreditLinkOfferView {
    pub amount_microusd: u64,
    /// The days the credit is live after its redemption.
    pub credit_days: u32,
    /// Whether a redemption is left and the link may still be redeemed.
    pub redeemable: bool,
}

/// Reserves one redemption of a credit link for a sign-up for 15 minutes
/// (`ReserveCreditLink`): the website asks, with the reservation its
/// visitor holds of the same link, if any, which is answered again.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReserveCreditLinkRequest {
    pub token: String,
    #[serde(default)]
    pub reservation_id: Option<Uuid>,
}

/// A sign-up's reservation of a credit link's redemption.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct CreditLinkReservationView {
    pub reservation_id: Uuid,
    pub amount_microusd: u64,
    pub credit_days: u32,
    pub reserved_until: DateTime<Utc>,
}

/// Activates an account with a credit link's reservation
/// (`ActivateWithCreditLink`): the three public keys of an activation,
/// signed with the key it registers, as an activation is.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActivateWithCreditLinkRequest {
    pub reservation_id: Uuid,
    pub authentication_public_key: String,
    pub billing_public_key: String,
    pub recovery_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_website_login: Option<InitialWebsiteLoginRequest>,
}

/// Redeems a credit link for the account (`RedeemCreditLink`): the link
/// as pasted, or its token, and the sign-up's reservation of it this
/// browser holds, if any, which the redemption takes instead of another
/// (the website's, from its cookie).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RedeemCreditLinkRequest {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation_id: Option<Uuid>,
}

/// The trial credit a redemption added and the date it expires.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct CreditLinkRedeemedView {
    pub amount_microusd: u64,
    pub expires_at: DateTime<Utc>,
}

/// A GitHub login's start (`StartGithubLogin`, public): GitHub's sign-in
/// URL, valid until `expires_at` (10 minutes). The website keeps `nonce` in
/// a cookie and sends it back with GitHub's return to prevent login CSRF.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GithubLoginStart {
    pub authorize_url: String,
    /// 16 random bytes in base64url without padding.
    pub nonce: String,
    pub expires_at: DateTime<Utc>,
}

/// GitHub's return to a login (`GithubLogin`, public): the OAuth `state`,
/// the code GitHub gave, and the nonce the browser kept.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GithubLoginRequest {
    pub state: String,
    pub code: String,
    pub nonce: String,
}

/// The length of a GitHub login's OAuth state (36 bytes in base64url),
/// which tells it from a claim's ID (22) when GitHub sends the browser
/// back.
pub const GITHUB_LOGIN_STATE_LENGTH: usize = 48;

/// The GitHub sign-in's return (`CompleteTrialClaim`): the claim's ID
/// (the OAuth `state` without the website's nonce), and the code GitHub
/// gave.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteTrialClaimRequest {
    pub state: String,
    pub code: String,
}

/// The account's trial, in its balance (`GetAccountBalance`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountTrialView {
    /// What is left of the trial credit while it is live, which every
    /// charge draws first; 0 once it ended.
    pub credit_left_microusd: i64,
    pub expires_at: DateTime<Utc>,
    /// Whether the trial's limits hold: until a deposit lifts them.
    pub limited: bool,
    /// When the credit ended: expired, or ended by the operator.
    #[serde(default)]
    pub ended_at: Option<DateTime<Utc>>,
    /// Whether the account was given the GitHub trial credit, which it is
    /// given once; a credit link's credit is not it (backlog item 294 of
    /// the platform). `None` from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_credit_given: Option<bool>,
    /// While the limits hold: the spendable balance a deposit must leave to
    /// lift them, which is what the account's instances and VPN connections
    /// hold of its trial credit, taken over by the balance then (backlog
    /// item 297 of the platform). `None` once the limits are lifted, and
    /// from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lift_needs_microusd: Option<u64>,
    /// The trial credit the account's instances and VPN connections hold,
    /// apart from `credit_left_microusd` and from the balance's
    /// `reserved_microusd`. `None` from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit_held_microusd: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountView {
    pub account_alias: String,
    pub deposit_memo: String,
    pub key_epoch: u64,
    pub status: String,
    /// The account's website password, when one is set (`GetAccount`);
    /// `None` when none is, and in the answers of activation and of a move
    /// to another account key, which ends it.
    #[serde(default)]
    pub website_password: Option<WebsitePasswordView>,
    /// The GitHub account linked to it (`GetAccount`), if one is; `None`
    /// in the answers of activation and of a move to another account key.
    #[serde(default)]
    pub github: Option<AccountGithubView>,
    /// The operator's suspension of the account, while one holds
    /// (`GetAccount`); `None` otherwise, and from older backends.
    #[serde(default)]
    pub suspension: Option<AccountSuspensionView>,
    /// The account's two-factor codes, while they are on (`GetAccount`);
    /// `None` otherwise, in the answers of activation and of a move to
    /// another account key, and from older backends.
    #[serde(default)]
    pub totp: Option<TotpView>,
}

/// Why the operator suspended an account: the facts and the rule they
/// break. A suspended account reads everything and changes nothing but
/// its support tickets, its notifications and its sessions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AccountSuspensionView {
    pub reason: String,
    pub rule: String,
    pub suspended_at: DateTime<Utc>,
}

/// Who sent a request: the account, its role and provider profile, the key
/// behind the request, and the website session it came with.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[allow(clippy::struct_excessive_bools)] // A wire format of flags.
pub struct AccountSessionView {
    pub account_alias: String,
    /// Whether the account holds the operator role, which the operator
    /// endpoints require.
    pub is_operator: bool,
    /// The account's provider profile, when it has one.
    pub provider_id: Option<Uuid>,
    /// The key that signed the request, or for a website session the key
    /// whose login link began it.
    pub auth_key_id: String,
    /// The website session the request came with; `None` for a request
    /// signed with an account key, which has none.
    pub session: Option<WebsiteSessionView>,
    /// Whether the account is a trial whose limits hold (no deposit yet):
    /// it rents with a shared IP at any size on operator-owned hosts and
    /// up to two vCPUs from approved providers.
    /// Absent from older backends.
    #[serde(default)]
    pub trial_limited: bool,
    /// The operator's suspension of the account, while one holds; absent
    /// otherwise, and from older backends.
    #[serde(default)]
    pub suspension: Option<AccountSuspensionView>,
    /// Whether the account has two-factor codes on, so that a code can make
    /// a website session's login fresh (`ConfirmSessionCode`). Absent from
    /// older backends.
    #[serde(default)]
    pub totp_enabled: bool,
    /// Whether VPN connections are offered (the platform's `vpn_enabled`),
    /// so the website shows them in its navigation. Absent from older
    /// backends.
    #[serde(default)]
    pub vpn_enabled: bool,
}

/// A website session of the account.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WebsiteSessionView {
    pub session_id: Uuid,
    pub created_at: DateTime<Utc>,
    /// When the session ends at the latest, unless it is revoked first: the
    /// end its login set, or sooner for the operator.
    pub expires_at: DateTime<Utc>,
    /// When it was last used, to the minute; the website's live updates do
    /// not count. `None` until its first use is recorded.
    #[serde(default)]
    pub last_used_at: Option<DateTime<Utc>>,
    /// When it ends unless it is used before then (the idle timeout).
    #[serde(default)]
    pub idle_expires_at: Option<DateTime<Utc>>,
}

/// A website session of the account that still works, as the account's
/// session list shows it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ActiveSessionView {
    pub session_id: Uuid,
    pub created_at: DateTime<Utc>,
    /// When it ends at the latest, unless it is revoked first.
    pub expires_at: DateTime<Utc>,
    /// When it was last used, to the minute; the website's live updates do
    /// not count. `None` until its first use is recorded.
    pub last_used_at: Option<DateTime<Utc>>,
    /// When it ends unless it is used before then (the idle timeout).
    pub idle_expires_at: DateTime<Utc>,
    /// The account key whose login link began it, or which set the
    /// website password it began with.
    pub auth_key_id: String,
    /// Whether it is the session the request came with.
    pub current: bool,
    /// How it began: `link` (a login link), `password` (the website
    /// password) or `github` (a GitHub login). A backend older than the
    /// password answers none: `link`.
    #[serde(default = "link_origin")]
    pub origin: String,
}

/// The origin of a session a backend names none of: a login link, the
/// only way one began before the website password.
fn link_origin() -> String {
    "link".to_owned()
}

/// One rental of a provider's host, as its usage page names it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderRentalView {
    pub instance_id: Uuid,
    pub hostname: String,
    /// What its renter calls it now; empty from an older backend.
    #[serde(default)]
    pub name: String,
    /// `vm`, `container` or `session_pool`; empty from an older backend.
    #[serde(default)]
    pub kind: String,
    pub state: String,
    pub vcpu_count: u32,
    pub memory_bytes: u64,
    pub root_disk_bytes: u64,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HistoryPage {
    pub items: Vec<serde_json::Value>,
    pub next_cursor: Option<String>,
    /// An instance's monthly projection, beside its renter's usage
    /// (`GetInstanceUsage`) and on no other page. Absent from older
    /// backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<InstanceProjectionView>,
}

/// A session pool owned by the authenticated account.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SessionPoolView {
    pub pool_id: Uuid,
    pub name: String,
    pub offering_id: String,
    pub state: SessionPoolState,
    pub vcpu_count: u32,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    pub created_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
}

/// The state of a session pool.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionPoolState {
    PendingPayment,
    Provisioning,
    Ready,
    Deleting,
    Deleted,
    Failed,
    /// A state added by a newer backend.
    #[serde(other)]
    Unknown,
}

/// What a ledger transaction records, as each item of the account history
/// names it (`kind`) and the history's `kind` filter takes it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum LedgerKind {
    Deposit,
    Usage,
    NetworkUsage,
    BackupStorage,
    GatewayCharge,
    /// A cloud rental's monthly charge for its address.
    AddressCharge,
    HostCreation,
    InstanceCreation,
    BackupCreation,
    BackupRestore,
    /// A link to download a hosted backup, charged as its restore (item
    /// 215).
    BackupDownload,
    SlaCredit,
    Payout,
    Adjustment,
    ReservationHold,
    ReservationRelease,
    ReservationForfeit,
    Refund,
    /// A trial's credit, granted by the platform.
    TrialCredit,
    /// What was left of a trial's credit, taken back at its end.
    TrialExpiry,
    /// A closed account's balance, refunded as a payout.
    RenterRefund,
    /// A closed account's balance below the minimum refund, or above a
    /// withdrawal's cap, which is not paid out.
    RefundForfeit,
    /// A closed account's SLA credit, given back to its provider.
    SlaCreditReturn,
    /// A provider's request for a display name, holding its charge.
    DisplayNameHold,
    /// That charge released: the request was rejected or withdrawn.
    DisplayNameRelease,
    /// That charge, paid to the platform: the name was approved.
    DisplayNameCharge,
    /// A provider's released earnings, converted to MMX (item 212).
    EarningsConversion,
    /// A VPN connection's gateway and tracked connections, a month's price
    /// charged each 15 minutes (backlog 161b).
    VpnCharge,
    /// A VPN connection's traffic through its gateway.
    VpnUsage,
    /// A VPN connection's setup fee for an address of its own.
    VpnCreation,
    /// A provider's security deposit, from its owner's balance (item 243).
    SecurityDeposit,
    /// A withdrawal of that deposit, paid back to the balance.
    SecurityDepositReturn,
    /// That deposit, kept by the platform when cheating was proven.
    SecurityDepositForfeit,
    /// A limited trial's hold of its trial credit for an instance or a VPN
    /// connection (backlog item 297 of the platform).
    TrialReservation,
    /// That hold's credit back in the trial credit.
    TrialReservationRelease,
    /// A deposit that lifted the trial's limits, holding the balance in
    /// the trial credit's place.
    TrialReservationTransfer,
    AppCharge,
    AppHold,
    AppHoldRelease,
    /// A platform app's recurring charge, such as its storage, paid by the
    /// balance or a live trial's credit (item 323d24 of the platform).
    AppRecurringCharge,
    /// What users paid a platform app for work done on that app's rentals,
    /// credited to the app's account. A row of the totals by period only,
    /// never a transaction of the account history.
    #[cfg_attr(feature = "clap", value(skip))]
    AppIncome,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

/// What a website request asks the CLI to approve: the operations only the
/// seed can carry out, a hosted backup's restore over its instance or into
/// a new one, since only the seed's recovery key decrypts a hosted backup,
/// and the instance actions only an account key may sign (item 262):
/// reinstall, reset access and rescue (item 296), and the snapshots' (item
/// 298). A website session does everything else itself.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserOperation {
    RestoreBackup {
        instance_id: Uuid,
        backup_id: Uuid,
    },
    CreateFromBackup {
        offering_id: String,
        backup_id: Uuid,
        gateway_tier: Option<GatewayTier>,
        hostname: Option<String>,
        /// The new instance's name ([`InstanceView::name`]); its hostname
        /// when absent, as from a website of before.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// The new instance's tags ([`CreateInstanceRequest::tags`]); the
        /// backup's instance's when absent, as from a website of before.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tags: Option<Vec<String>>,
        /// The LAN mesh whose hosts alone may take the new instance
        /// ([`CreateInstanceRequest::lan_mesh_id`]), asked from its
        /// capacity; any host of the offering when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lan_mesh_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cloud_bandwidth: Option<CloudBandwidthQuote>,
        /// The new instance's root disk
        /// ([`CreateInstanceRequest::root_disk_bytes`]); the size's standard
        /// one when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root_disk_bytes: Option<u64>,
    },
    /// Reinstall an instance with exactly this request (item 296).
    ReinstallInstance {
        instance_id: Uuid,
        request: ReinstallInstanceRequest,
    },
    /// Reset an instance's SSH access with exactly this request (item 296).
    ResetInstanceAccess {
        instance_id: Uuid,
        request: ResetInstanceAccessRequest,
    },
    /// Boot an instance into rescue with exactly this request (item 296).
    RescueInstance {
        instance_id: Uuid,
        request: RescueInstanceRequest,
    },
    /// Take a snapshot of an instance with exactly this request (item 298).
    CreateInstanceSnapshot {
        instance_id: Uuid,
        request: CreateInstanceSnapshotRequest,
    },
    /// Return an instance's root disk to its snapshot (item 298).
    ResetInstanceSnapshot {
        instance_id: Uuid,
        snapshot_id: Uuid,
    },
    /// Delete an instance's snapshot (item 298).
    DeleteInstanceSnapshot {
        instance_id: Uuid,
        snapshot_id: Uuid,
    },
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// A [`BrowserOperation`] as a website session asks for it: it refuses a
/// kind, a field and a gateway tier it does not know, as the request did
/// before `ghost` read the operation with a fallback.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserOperationInput {
    RestoreBackup {
        instance_id: Uuid,
        backup_id: Uuid,
    },
    CreateFromBackup {
        offering_id: String,
        backup_id: Uuid,
        #[serde(default, deserialize_with = "known_option")]
        gateway_tier: Option<GatewayTier>,
        hostname: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tags: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lan_mesh_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cloud_bandwidth: Option<CloudBandwidthQuote>,
        /// The new instance's root disk
        /// ([`CreateInstanceRequest::root_disk_bytes`]); the size's standard
        /// one when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root_disk_bytes: Option<u64>,
    },
    ReinstallInstance {
        instance_id: Uuid,
        request: ReinstallInstanceRequest,
    },
    ResetInstanceAccess {
        instance_id: Uuid,
        request: ResetInstanceAccessRequest,
    },
    RescueInstance {
        instance_id: Uuid,
        request: RescueInstanceRequest,
    },
    CreateInstanceSnapshot {
        instance_id: Uuid,
        request: CreateInstanceSnapshotRequest,
    },
    ResetInstanceSnapshot {
        instance_id: Uuid,
        snapshot_id: Uuid,
    },
    DeleteInstanceSnapshot {
        instance_id: Uuid,
        snapshot_id: Uuid,
    },
}

impl From<BrowserOperationInput> for BrowserOperation {
    fn from(input: BrowserOperationInput) -> Self {
        match input {
            BrowserOperationInput::RestoreBackup {
                instance_id,
                backup_id,
            } => Self::RestoreBackup {
                instance_id,
                backup_id,
            },
            BrowserOperationInput::CreateFromBackup {
                offering_id,
                backup_id,
                gateway_tier,
                hostname,
                name,
                tags,
                lan_mesh_id,
                cloud_bandwidth,
                root_disk_bytes,
            } => Self::CreateFromBackup {
                offering_id,
                backup_id,
                gateway_tier,
                hostname,
                name,
                tags,
                lan_mesh_id,
                cloud_bandwidth,
                root_disk_bytes,
            },
            BrowserOperationInput::ReinstallInstance {
                instance_id,
                request,
            } => Self::ReinstallInstance {
                instance_id,
                request,
            },
            BrowserOperationInput::ResetInstanceAccess {
                instance_id,
                request,
            } => Self::ResetInstanceAccess {
                instance_id,
                request,
            },
            BrowserOperationInput::RescueInstance {
                instance_id,
                request,
            } => Self::RescueInstance {
                instance_id,
                request,
            },
            BrowserOperationInput::CreateInstanceSnapshot {
                instance_id,
                request,
            } => Self::CreateInstanceSnapshot {
                instance_id,
                request,
            },
            BrowserOperationInput::ResetInstanceSnapshot {
                instance_id,
                snapshot_id,
            } => Self::ResetInstanceSnapshot {
                instance_id,
                snapshot_id,
            },
            BrowserOperationInput::DeleteInstanceSnapshot {
                instance_id,
                snapshot_id,
            } => Self::DeleteInstanceSnapshot {
                instance_id,
                snapshot_id,
            },
        }
    }
}

/// Bind a browser operation intent to the job that carried it out.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteOperationIntentRequest {
    pub job_id: Uuid,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BrowserOperationView {
    pub intent_id: Uuid,
    pub operation: BrowserOperation,
    pub expires_at: DateTime<Utc>,
    pub started_job_id: Option<Uuid>,
    pub completed_job_id: Option<Uuid>,
    /// Why the backend refused the last attempt to carry the request out,
    /// while no job has started. Absent from older backends.
    #[serde(default)]
    pub refusal: Option<BrowserOperationRefusalView>,
}

/// The error the backend answered an attempt to carry out an approved
/// browser operation with, as the CLI got it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BrowserOperationRefusalView {
    pub code: String,
    pub message: String,
    pub refused_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountActivationTerms {
    pub deposit_address: String,
    pub minimum_deposit_mmx_atomic: u64,
    pub minimum_confirmations: u32,
    /// Current public quote for funding/payout estimates. Missing on older servers.
    #[serde(default)]
    pub mmx_exchange_rate: Option<MmxExchangeRateView>,
    /// The trial credit a GitHub sign-up comes with while trials are open
    /// (when the GitHub account qualifies); none while they are closed,
    /// when a sign-up makes the account without credit, and from older
    /// servers.
    #[serde(default)]
    pub trial_credit_microusd: Option<u64>,
    /// How old, in days, a GitHub account must be to bring the trial credit;
    /// none without the credit, and from older servers.
    #[serde(default)]
    pub trial_github_minimum_age_days: Option<u32>,
}

mod activation_fee_decimal {
    use serde::{Deserialize, Deserializer, Serializer, de};

    #[allow(
        clippy::trivially_copy_pass_by_ref,
        reason = "Serde field serializers receive references"
    )]
    pub(super) fn serialize<S: Serializer>(fee: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(fee)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value.is_empty() || value.len() > 19 || !value.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(de::Error::custom(
                "expected a decimal activation fee in microdollars",
            ));
        }
        value.parse().map_err(de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EvmDepositToken {
    pub chain_id: u64,
    pub network: String,
    pub symbol: String,
    pub contract: String,
    pub decimals: u8,
    pub transaction_explorer_url: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EvmDepositTerms {
    pub enabled: bool,
    pub minimum_storage_microusd: u64,
    pub minimum_activation_microusd: u64,
    #[serde(default, with = "activation_fee_decimal")]
    pub activation_fee_microusd: u64,
    pub tokens: Vec<EvmDepositToken>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvmDepositLookup {
    #[serde(default)]
    pub chain_id: Option<u64>,
    #[serde(default)]
    pub custody_version: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvmDepositOwnerRequest {
    pub authentication_public_key: String,
    #[serde(default)]
    pub lookup: EvmDepositLookup,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActivateWithEvmDepositRequest {
    pub authentication_public_key: String,
    pub billing_public_key: String,
    pub recovery_public_key: String,
    #[serde(default, with = "activation_fee_decimal")]
    pub maximum_activation_fee_microusd: u64,
    #[serde(default)]
    pub lookup: EvmDepositLookup,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_website_login: Option<InitialWebsiteLoginRequest>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvmDepositStatus {
    Pending,
    Confirmed,
    Failed,
    Credited,
    ClosedAccount,
    OutOfRange,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EvmDepositTransaction {
    pub chain_id: u64,
    /// A failed transaction may have no token transfer event.
    pub symbol: Option<String>,
    pub transaction_hash: String,
    pub explorer_url: String,
    pub log_index: Option<u64>,
    pub amount_microusd: Option<u64>,
    pub status: EvmDepositStatus,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EvmDepositView {
    #[serde(default)]
    pub chain_id: Option<u64>,
    pub address: Option<String>,
    pub custody_version: Option<u32>,
    /// The account's deposit address on every network the server has
    /// checked, by chain. `chain_id`, `address` and `custody_version` stay
    /// the first of them. Older servers leave it out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<EvmDepositAddress>,
    pub minimum_microusd: u64,
    pub confirmed_microusd: u64,
    pub remaining_microusd: u64,
    #[serde(default, with = "activation_fee_decimal")]
    pub activation_fee_microusd: u64,
    pub waiting_microusd: u64,
    /// Observed deposits not yet credited, including legs below the minimum.
    #[serde(default)]
    pub pending_microusd: u64,
    /// `pending_microusd` by network and token, one entry for each with a
    /// non-zero amount. Older servers leave it out, and so does an answer
    /// with nothing pending.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_by_token: Vec<EvmDepositPending>,
    pub transactions: Vec<EvmDepositTransaction>,
}

/// An account's deposit address on one network.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EvmDepositAddress {
    pub chain_id: u64,
    pub address: String,
    pub custody_version: u32,
}

/// The observed deposits not yet credited on one network in one token.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EvmDepositPending {
    pub chain_id: u64,
    pub symbol: String,
    pub pending_microusd: u64,
}

/// What became of a deposit, by its transaction (`GetDepositLookup`,
/// public, backlog item 214): each output it paid to the deposit address,
/// with only what the chain shows anyway, never a memo or an account.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DepositLookupView {
    pub transaction_id: String,
    pub outputs: Vec<DepositLookupOutput>,
}

/// One output of a deposit: its amount, its state (`credited`, `pending`,
/// `returning`, `returned` or `kept`; another state may come from a later
/// server) and, as they apply, its return.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DepositLookupOutput {
    pub amount_mmx_atomic: u64,
    pub state: String,
    /// The transaction that sent it back, once it is `returned`.
    #[serde(default)]
    pub return_transaction_id: Option<String>,
    /// What its return pays, while it is `returning` and once `returned`:
    /// its amount less the return's fee.
    #[serde(default)]
    pub return_amount_mmx_atomic: Option<u64>,
    /// When a `pending` deposit to a memo no account holds is sent back if
    /// no account takes it by then.
    #[serde(default)]
    pub returns_after: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MmxExchangeRateView {
    /// Exact decimal USD per whole MMX (also micro-USD per atomic MMX).
    pub usd_per_mmx: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LoginGrant {
    pub login_url: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RedeemLoginGrantRequest {
    pub token: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RedeemLoginGrantResponse {
    pub session_token: String,
    pub expires_at: DateTime<Utc>,
}

/// The account's website password, as the account sees it: when it was
/// set, and when it expires if the account chose an expiry. The password
/// itself is never stored; see [`crate::website_password`].
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WebsitePasswordView {
    pub created_at: DateTime<Utc>,
    /// `None`: it does not expire.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Sets the account's website password, or replaces it
/// (`SetWebsitePassword`, signed with the account key): only the public key
/// the client derived from the password it generated
/// ([`crate::website_password::signing_key`]).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetWebsitePasswordRequest {
    /// The Ed25519 public key, 32 bytes in base64url without padding.
    pub public_key: String,
    /// Days until the password stops logging in, 1 to 3650; it never
    /// expires when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_days: Option<u32>,
}

/// The longest expiry a website password may have, in days (10 years).
pub const MAX_WEBSITE_PASSWORD_DAYS: u32 = 3650;

/// What removing the website password did (`RemoveWebsitePassword`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WebsitePasswordRemoved {
    /// Whether a password was set and is removed now; false when none was.
    pub removed: bool,
}

/// Asks for a password login's challenge (`CreatePasswordChallenge`,
/// public). Any well-formed alias gets one, whether an account has it or
/// not.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordChallengeRequest {
    pub account_alias: String,
}

/// A password login's opaque challenge: 32 bytes, single use, until
/// `expires_at` (60 seconds). A client signs the bytes as given.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PasswordChallenge {
    /// The 32 bytes in base64url without padding.
    pub challenge: String,
    pub expires_at: DateTime<Utc>,
}

/// Logs in with the website password (`PasswordLogin`, public): the
/// challenge and the signature of
/// [`crate::website_password::login_message`] over the alias, the website's
/// origin and the challenge, by the key derived from the password.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordLoginRequest {
    pub account_alias: String,
    /// The challenge as [`PasswordChallenge::challenge`] gave it.
    pub challenge: String,
    /// The Ed25519 signature, 64 bytes in base64url without padding.
    pub signature: String,
}

/// The account's two-factor codes (`GetAccount`, `EnableTotp`): since
/// when they are on. The secret never leaves the backend again.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TotpView {
    pub enabled_at: DateTime<Utc>,
}

/// Turns two-factor codes on, or moves them to a new secret (`EnableTotp`,
/// signed with the account key): the secret the client made
/// ([`crate::totp::SECRET_BYTES`] bytes in base32) and one current code of
/// it, without which nothing changes.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnableTotpRequest {
    pub secret: String,
    /// Six digits.
    pub code: String,
}

/// What turning two-factor codes off did (`DisableTotp`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TotpDisabled {
    /// Whether codes were on and are off now; false when they were off.
    pub disabled: bool,
}

/// Completes a website login of an account with two-factor codes
/// (`CodeLogin`, public): the challenge a password or GitHub login was
/// answered with (401 `code_required`, [`ErrorResponse::code_challenge`]),
/// and a current code.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodeLoginRequest {
    pub challenge: String,
    /// Six digits.
    pub code: String,
}

/// Makes the website session's login fresh with a current code
/// (`ConfirmSessionCode`), for the changes that need a recent login.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCodeRequest {
    /// Six digits.
    pub code: String,
}

/// Until when the session's login is fresh (`ConfirmSessionCode`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SessionCodeView {
    pub fresh_until: DateTime<Utc>,
}

/// What a logout or a revocation of every website session ended.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SessionRevocationView {
    /// Active website sessions that no longer authenticate.
    pub revoked_sessions: u32,
    /// Unused login grants that can no longer be redeemed.
    pub cancelled_login_grants: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrateAccountSeedRequest {
    pub new_authentication_public_key: String,
    pub new_billing_public_key: String,
    pub new_recovery_public_key: String,
    pub new_key_signature: String,
}

/// The kind of an action that waits the account's timelock (item 202).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingAccountActionKind {
    /// Closing the account, with its refund address; the operator closes
    /// it once the wait has passed.
    AccountClose,
    /// The move to a new account key.
    SeedMigration,
    /// A change of the provider's payout address.
    PayoutAddress,
    #[serde(other)]
    Unknown,
}

/// Where a pending account action stands.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingAccountActionState {
    /// Waiting for `effective_at`; any login of the account may cancel it.
    Pending,
    Cancelled,
    Done,
    /// A check at its time refused it (`failure` says why).
    Failed,
    #[serde(other)]
    Unknown,
}

/// An action of the account that waits the timelock before it takes
/// effect (item 202): `ListPendingAccountActions`, and the answer to a
/// request that starts one.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PendingAccountActionView {
    pub action_id: Uuid,
    pub kind: PendingAccountActionKind,
    pub state: PendingAccountActionState,
    pub requested_at: DateTime<Utc>,
    /// When it takes effect.
    pub effective_at: DateTime<Utc>,
    /// Who asked: `key` (a request signed with the account key),
    /// `session:<id>` (a website session), or `operator` (a close request
    /// the operator recorded for the holder, confirmed in a ticket).
    pub requested_by: String,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    /// Who cancelled it: `key`, `session:<id>`, `replaced` by a newer
    /// request of the kind, or `key_moved` when the account moved to a new
    /// account key.
    #[serde(default)]
    pub cancelled_by: Option<String>,
    #[serde(default)]
    pub failure: Option<String>,
    /// What it changes to: the refund address of a close, the new payout
    /// address, the new account key's ID.
    #[serde(default)]
    pub target: Option<String>,
}

/// The holder's request to close the account (item 202): it waits the
/// timelock, then the operator refunds the balance to `refund_address` and
/// closes the account.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestAccountCloseRequest {
    /// The MMX address the refund is paid to; needed when there is one.
    #[serde(default)]
    pub refund_address: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountAuthKeyView {
    pub key_id: String,
    pub kind: String,
    pub label: String,
    pub capabilities: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// An SSH public key the account saved for new instances: the website
/// offers every saved key, checked, when an instance is rented or
/// reinstalled, and the CLI installs every saved key unless the keys are
/// named on its command line. The keys chosen are copied into the instance
/// when it is made, so a later change here changes no existing instance.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountSshKeyView {
    pub ssh_key_id: Uuid,
    /// The owner's name for it, such as the machine it belongs to.
    pub label: String,
    /// The OpenSSH public key line, as `authorized_keys` takes it.
    pub public_key: String,
    /// Its type, such as `ssh-ed25519`.
    pub key_type: String,
    /// Its SHA-256 fingerprint as `ssh-keygen -l` shows it:
    /// `SHA256:` and the base64 digest of the key blob, without padding.
    pub fingerprint: String,
    pub created_at: DateTime<Utc>,
}

/// Save an SSH public key in the account, under a label of its own.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddAccountSshKeyRequest {
    pub label: String,
    pub public_key: String,
}

/// Forget a saved SSH key (item 195). The request is signed with the
/// account key, and its body names the key it removes, so that the
/// signature binds the removal to that key and no other: the host's agent
/// takes the signed removal as the end of the key's access to the console.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveAccountSshKeyRequest {
    /// The SHA-256 digest of the key's blob, in unpadded base64url
    /// ([`ssh_key_sha256`]).
    pub key_sha256: String,
}

/// The SHA-256 digest of the blob of the OpenSSH public key line
/// `public_key` (its type, the standard-base64 blob and an optional
/// comment, as [`valid_guest_ssh_public_key`] takes it), or `None` for a line
/// that is not one.
#[must_use]
pub fn ssh_key_sha256(public_key: &str) -> Option<[u8; 32]> {
    use sha2::{Digest as _, Sha256};

    let (_, blob) = ssh_public_key_parts(public_key.trim())?;
    Some(Sha256::digest(blob).into())
}

/// [`ssh_key_sha256`] of `public_key` in unpadded base64url, as
/// [`RemoveAccountSshKeyRequest::key_sha256`] names it.
#[must_use]
pub fn ssh_key_sha256_text(public_key: &str) -> Option<String> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    ssh_key_sha256(public_key).map(|digest| URL_SAFE_NO_PAD.encode(digest))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateHostEnrollmentTokenRequest {
    pub label: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostEnrollmentToken {
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

/// The query of `GET /v1/catalog/offerings` (`ListOfferings`): catalog
/// filters and pagination. An unreadable value receives 400 `invalid_query`;
/// unknown parameters are ignored. Serialization omits absent fields and
/// keeps field order.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfferingFilters {
    /// A provider by its ID or its owner's account alias, in any case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// A location code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// A two-letter ISO country code, in any case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// A continent code (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA`), in any
    /// case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continent: Option<String>,
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode: Option<HostMode>,
    /// Which address the list prices, orders by and offers: absent is
    /// [`IpChoice::Dedicated`]; [`IpChoice::Any`] lists every offering,
    /// and [`IpChoice::SharedReference`] every offering at the platform's
    /// shared IP price. The cursor `after` is the price of this choice.
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub ip: Option<IpChoice>,
    /// Which offerings by what they can be rented as: absent is
    /// [`KindChoice::Vm`], the offerings a VM can take, as every client of
    /// before reads the list; [`KindChoice::Container`] those a container
    /// instance can take; [`KindChoice::Any`] every offering.
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<KindChoice>,
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub cpu_tier: Option<CpuTier>,
    /// At least one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_vcpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_root_disk_bytes: Option<u64>,
    /// At least one: only offerings of which this many instances can be
    /// rented now ([`OfferingView::available_instances`], with `host_id`
    /// that host's count).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_available: Option<u32>,
    /// The offerings of this host, each with the count of instances that
    /// host alone can admit ([`OfferingView::available_instances`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<Uuid>,
    /// The offerings with a host in this LAN mesh ([`LanMeshView`]), each
    /// with only those hosts in `host_ids` and their count of instances
    /// in [`OfferingView::available_instances`]. An ID no LAN mesh has is
    /// refused; a LAN mesh without hosts now lists none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_mesh: Option<Uuid>,
    /// How many to list, 1 to [`OfferingFilters::MAXIMUM_LIMIT`] (that
    /// many without it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Where the page starts: after the offering of this listed price and
    /// ID, the last one the page before listed, as `PRICE.ID`
    /// ([`OfferingFilters::after`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// At least one: only offerings whose CPU score
    /// ([`OfferingView::cpu_benchmark`]) has at least this single-thread
    /// score; an offering without a score is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_single_thread_mark: Option<u32>,
    /// At least one: only offerings whose CPU score has at least this
    /// total figure for the size
    /// ([`CpuBenchmarkView::estimated_instance_mark`]); an offering
    /// without a score is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_instance_mark: Option<u64>,
    /// Minimum peak combined read/write IOPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_burst_iops: Option<u64>,
    /// Minimum sustained combined read/write IOPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_sustained_iops: Option<u64>,
    /// Minimum peak root-disk write throughput, in bytes per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_burst_write_bytes_per_second: Option<u64>,
    /// Minimum sustained root-disk write throughput, in bytes per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_sustained_write_bytes_per_second: Option<u64>,
    /// Minimum bandwidth limit for the selected address, in Mbit/s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_bandwidth_mbit: Option<u64>,
    /// Maximum traffic price for the selected address, in micro-USD per TB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_traffic_microusd_per_tib: Option<u64>,
    /// Only offerings of this CPU model ([`OfferingView::cpu_model`]),
    /// compared trimmed and in any case; at most 200 characters. A model
    /// no offering has lists none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_model: Option<String>,
    /// 1 to 4: only offerings every host of which has at least this x86-64
    /// level ([`OfferingView::host_minimum_x86_64_level`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_x86_64_level: Option<u8>,
    /// Only offerings every host of which has this memory
    /// ([`OfferingView::memory_technology`], [`OfferingView::memory_ecc`]).
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub memory: Option<MemoryChoice>,
    /// Only offerings whose root pool drives are all of this class
    /// ([`StorageDeviceInventory::class`]).
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub disk: Option<DiskChoice>,
    /// `true`: only offerings whose root storage has a redundant RAID level:
    /// software `raid1`, `raid4`, `raid5`, `raid6` or `raid10`, or a
    /// hardware level numbered from 1 (`raid1`, `raid1e`, `raid50`,
    /// `raid60`, …) or `raid01`, not `raid0`, `raid00` or the level-unknown
    /// `raid`. `false` or absent: no filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redundant_disks: Option<bool>,
    /// `true`: only offerings whose instances get a public IPv6
    /// ([`OfferingView::ipv6`]). `false` or absent: no filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
    /// Filter by the advertised minimum IPv6 allocation of the listed address or gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_prefix_length: Option<u8>,
    /// `true`: only offerings whose eligible charges trial credit can pay.
    /// All sizes on operator-owned hosts and up to two vCPUs from approved
    /// external providers qualify. An authenticated caller's own external
    /// provider is ineligible. `false` or absent: no filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_host: Option<bool>,
    /// The offerings with a host that can take a clone of the caller's
    /// instance of this ID now (item 311): its own host, the other hosts
    /// of its LAN mesh and the hosts it can link with over the internet, as
    /// `ListInstanceMeshHosts` lists them; each with only those hosts in
    /// `host_ids` and their count in
    /// [`OfferingView::available_instances`], as with `lan_mesh`. None for
    /// an instance the account does not have. Needs credentials; one of
    /// `clone_of`, `move_of` and `restore_of` at most.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_of: Option<Uuid>,
    /// As `clone_of`, for a move of the instance: the other hosts of its
    /// LAN mesh alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_of: Option<Uuid>,
    /// As `clone_of`, for a new instance from the caller's backup of this
    /// ID: a local backup's own host and the hosts it can be copied to
    /// (`ListBackupMeshHosts`); every host for a hosted backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_of: Option<Uuid>,
    /// The monthly traffic, in decimal gigabytes, an offering is priced
    /// for: 1, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000,
    /// 50000 or 100000. With this or `cpu_load_percent` the list prices
    /// each offering at that usage (its monthly total for the address
    /// asked for, a home offering's at the best gateway that carries the
    /// traffic without a bottleneck), leaves out those that cannot carry
    /// it, and orders by that total; the cursor `after` is that total.
    /// The one left out counts as 0. Without either the order is the
    /// listed price's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_traffic_gb: Option<u64>,
    /// The average CPU load, in percent of the offering's vCPUs, priced
    /// with `monthly_traffic_gb`: 1, 5, 10, 20, 30, 50, 70 or 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_load_percent: Option<u32>,
    /// Only offerings that take this published stock container image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stock_image: Option<String>,
}

/// Which memory a catalog list holds ([`OfferingFilters::memory`]).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum MemoryChoice {
    Ddr2,
    Ddr3,
    Ddr4,
    Ddr5,
    /// Error-correcting memory, of any generation.
    Ecc,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

impl MemoryChoice {
    /// The memory technology ([`OfferingView::memory_technology`]) this
    /// choice names, `None` for ECC and an unknown choice.
    #[must_use]
    pub const fn technology(self) -> Option<&'static str> {
        match self {
            Self::Ddr2 => Some("DDR2"),
            Self::Ddr3 => Some("DDR3"),
            Self::Ddr4 => Some("DDR4"),
            Self::Ddr5 => Some("DDR5"),
            Self::Ecc | Self::Unknown => None,
        }
    }
}

/// Which root pool drives a catalog list holds ([`OfferingFilters::disk`]).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum DiskChoice {
    Nvme,
    Ssd,
    Hdd,
    /// A hardware RAID controller's logical disk, of any media class.
    Raid,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

impl DiskChoice {
    /// The class or hardware RAID topology this choice names, `None` for an unknown choice.
    #[must_use]
    pub const fn class(self) -> Option<crate::hypervisor::StorageClass> {
        use crate::hypervisor::StorageClass;
        match self {
            Self::Nvme => Some(StorageClass::Nvme),
            Self::Ssd => Some(StorageClass::Ssd),
            Self::Hdd => Some(StorageClass::Hdd),
            Self::Raid => Some(StorageClass::Raid),
            Self::Unknown => None,
        }
    }
}

/// The order of the providers `GET /v1/catalog/providers` lists.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSort {
    /// The largest security deposit first (none counting as 0), then the
    /// largest total CPU score, then by provider ID.
    SecurityDeposit,
    /// The largest total CPU score first, then by provider ID: the order
    /// without a `sort`.
    CpuScore,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// The query of `GET /v1/catalog/providers` (`ListProviders`): a page of
/// the providers with a public offering, by their security deposit or
/// their total CPU score ([`ProviderSort`]). Unknown parameters are
/// ignored; serialization omits absent fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderListQuery {
    /// How many to list, 1 to [`ProviderListQuery::MAXIMUM_LIMIT`] (that
    /// many without it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Where the page starts: after the last provider the page before
    /// listed, as `SCORE.ID` for the CPU score order
    /// ([`ProviderListQuery::after`]) and `DEPOSIT.SCORE.ID` for the
    /// security deposit order ([`ProviderListQuery::after_deposit`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// The order: the CPU score order without it.
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub sort: Option<ProviderSort>,
}

impl ProviderListQuery {
    /// The most providers one page lists, and how many it lists without a
    /// `limit`.
    pub const MAXIMUM_LIMIT: usize = 100;

    /// The `after` of the page that follows the provider of `total` (its
    /// [`ProviderSummaryView::total_cpu_score`]) and `id`.
    #[must_use]
    pub fn after(total: u64, id: Uuid) -> String {
        format!("{total}.{id}")
    }

    /// The `after` of the security deposit order's page that follows the
    /// provider of `deposit` (its
    /// [`ProviderSummaryView::provider_security_deposit_microusd`], 0 for
    /// none), `total` and `id`.
    #[must_use]
    pub fn after_deposit(deposit: u64, total: u64, id: Uuid) -> String {
        format!("{deposit}.{total}.{id}")
    }
}

/// The query of `GET /v1/catalog/offerings/{offering_id}` (`GetOffering`).
/// Unknown parameters are ignored.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfferingQuery {
    /// The offering in this LAN mesh ([`LanMeshView`]): only its hosts in
    /// it, with their count of instances, as
    /// [`OfferingFilters::lan_mesh`] lists it; 404 when it has none there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_mesh: Option<Uuid>,
}

impl OfferingFilters {
    /// The most offerings one page lists, and how many it lists without a
    /// `limit`.
    pub const MAXIMUM_LIMIT: usize = 500;

    /// No filter but the address: every offering, whichever address it
    /// has ([`IpChoice::Any`]). What a page reads that means all of a
    /// host's or a provider's offerings, narrowed by the filters it then
    /// sets: without `ip` a list holds the dedicated ones alone, so an
    /// offering that only has a shared IP would be missing.
    #[must_use]
    pub fn of_any_ip() -> Self {
        Self {
            ip: Some(IpChoice::Any),
            ..Self::default()
        }
    }

    /// The `after` of the page that follows the offering of `price` (its
    /// [`OfferingView::price_for`] of the [`OfferingFilters::ip`] asked
    /// for) and `id`.
    #[must_use]
    pub fn after(price: u64, id: &str) -> String {
        format!("{price}.{id}")
    }
}

/// Which kind of public address a catalog list prices and offers
/// ([`OfferingFilters::ip`]).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum IpChoice {
    /// An address of the instance's own (a cloud host's address, a home
    /// offering's default gateway); the default.
    #[default]
    Dedicated,
    /// A slice of a shared address: a range of its ports.
    Shared,
    /// Either: every offering that has an address of one kind or the
    /// other, priced and ordered by its listed price
    /// ([`OfferingView::listed_price_microusd_per_month`]), as the catalog
    /// listed before this filter existed. For a reader that means all of
    /// a host's or a provider's offerings, a cloud offering whose hosts
    /// have no address left among them; the Capacity page and the CLI
    /// choose dedicated or shared.
    #[cfg_attr(feature = "clap", value(skip))]
    Any,
    /// Every offering, priced and ordered by the shared IP's cost, which the platform fixes
    /// ([`OfferingView::shared_ip_reference_microusd_per_month`]), also one that has no shared IP
    /// now: the website's Capacity list, whose renter then chooses the address on the offering's
    /// page. The strict list of the offerings that have a shared IP is [`IpChoice::Shared`]'s. Older
    /// backends refuse it with 400, as any value they do not know.
    #[cfg_attr(feature = "clap", value(skip))]
    SharedReference,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

/// What an instance is: a VM booting an operating system's image, or a container instance, a VM of
/// its own that boots the platform's kernel and init and runs a container image. An offering lists
/// which it can be rented as ([`OfferingView::kinds`]).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum InstanceKind {
    /// What an instance of before is, and what a request that names no
    /// kind creates.
    #[default]
    Vm,
    Container,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

/// Which offerings a catalog list holds by what they can be rented as
/// ([`OfferingFilters::kind`]).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum KindChoice {
    /// The offerings a VM can take; the default, so a client of before
    /// lists what it can rent.
    #[default]
    Vm,
    /// The offerings a container instance can take.
    Container,
    /// Every offering.
    Any,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

impl KindChoice {
    /// Whether an offering with `kinds` matches this choice. An offering
    /// without kinds is treated as a VM offering for compatibility.
    #[must_use]
    pub fn admits(self, kinds: &[InstanceKind]) -> bool {
        let has = |kind| kinds.contains(&kind) || (kinds.is_empty() && kind == InstanceKind::Vm);
        match self {
            Self::Vm => has(InstanceKind::Vm),
            Self::Container => has(InstanceKind::Container),
            Self::Any => true,
            Self::Unknown => false,
        }
    }
}

/// The query of `GET /v1/catalog/locations` (`ListLocations`), each field a
/// parameter of its name; as [`OfferingFilters`].
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LocationFilters {
    /// A two-letter ISO country code, in any case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// A continent code, in any case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continent: Option<String>,
    /// `true`: only the locations the catalog lists an offering in now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed: Option<bool>,
}

/// The query of `GET /v1/account/notifications` (`ListNotifications`),
/// each field a parameter of its name: a page of the inbox. The backend
/// refuses a parameter it does not know (400, `invalid_query`); serialized,
/// absent fields are left out.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationFilters {
    /// At most this many, 1 to 500 (a value outside is taken as the
    /// nearest); 100 by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    /// Only notifications older than this one, to page back through the
    /// inbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Uuid>,
}

/// A period of the account's and a provider's totals: a UTC hour, day or
/// month.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TotalsPeriod {
    Hour,
    #[default]
    Day,
    Month,
}

impl TotalsPeriod {
    /// The period as the query names it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Month => "month",
        }
    }
}

/// The query of `GET /v1/account/history/totals` (`AccountHistoryTotals`),
/// each field a parameter of its name: a page of the account's totals by
/// period, optionally of one instance or one kind of transaction, and
/// without a kind optionally without the reservations' holds and releases.
/// The backend refuses a parameter it does not know and a value it cannot
/// read (400, `invalid_query`); serialized, absent fields (and
/// `hide_reservations` when false) are left out, in the order of the
/// fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryTotalsQuery {
    pub period: TotalsPeriod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<Uuid>,
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<LedgerKind>,
    /// Where the page starts: the `next_cursor` of the page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// How many, 1 to 200; 50 by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// `true`: without a `kind`, leaves out reservation hold and release
    /// totals (`reservation_hold`, `reservation_release`, and a limited
    /// trial's `trial_reservation`, `trial_reservation_release` and
    /// `trial_reservation_transfer`, `app_hold`, `app_hold_release`); forfeits stay. Ignored with a
    /// `kind`. False by default. Field order preserves the API's
    /// unknown-parameter diagnostic.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hide_reservations: bool,
    /// Leaves out totals whose credit or charge is less than this many
    /// microdollars. A filtered page may have fewer than `limit` items and still
    /// have a `next_cursor`. None or 0 includes every total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_amount_microusd: Option<u64>,
}

/// The query of a page of a history the account reads newest first
/// (`AccountDeposits`, `AccountSlaCredits` and others), each field a
/// parameter of its name. The backend ignores a parameter it does not
/// know and refuses a value it cannot read (400, `invalid_query`);
/// serialized, absent fields are left out.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct PageQuery {
    /// Where the page starts: the `next_cursor` of the page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// How many, 1 to 200; 50 by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Instance IDs as a query parameter names several: separated by commas.
fn comma_separated(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The query of `GET /v1/instances` (`ListInstances`), each field a
/// parameter of its name: a window of the account's instances in the order
/// `sort` and `order` give (the newest first by default), those that are
/// not deleted unless `state` asks for them, and those the filters keep;
/// or with `ids` those it names, deleted or not. The backend refuses a
/// parameter it does not know and a value it cannot read (400,
/// `invalid_query`), and `ids` beside any other; serialized, absent fields
/// are left out, in the order of the fields, and `state` and `tag` are
/// repeated once for each of their values (`state=running&state=stopped`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InstanceListQuery {
    /// The instances to read: 1 to 100 IDs separated by commas
    /// ([`InstanceListQuery::named`]).
    pub ids: Option<String>,
    /// How many, 1 to 500; 500 by default.
    pub limit: Option<u32>,
    /// Those listed after this one of the account, in the list's order.
    pub before: Option<Uuid>,
    /// Only the instances in these states, as stored: a running or stopped
    /// instance a restore is rebuilding is listed `provisioning` but kept
    /// by its stored state (`busy` finds it). Every state but deleted when
    /// empty.
    pub state: Vec<InstanceStateFilter>,
    /// Only those with a job under way (`true`), or without one (`false`):
    /// any job the instance's state shows (a creation, an upgrade, a restore, a
    /// backup, ...).
    pub busy: Option<bool>,
    /// Only those whose host is in this location (its code).
    pub location: Option<String>,
    /// Only those of this provider, by its alias, in any case.
    pub provider: Option<String>,
    /// Only those on home or on cloud hosts.
    pub mode: Option<HostModeFilter>,
    /// Only those whose root disk holds this catalog image, or that run
    /// this stock container image (its slug).
    pub image: Option<String>,
    /// Only those whose name (what the renter calls the instance, its
    /// hostname unless renamed) starts with this, in any case: 1 to 253
    /// letters, digits, hyphens and dots.
    pub name: Option<String>,
    /// Only those that carry every one of these tags ([`valid_tag`], at
    /// most [`MAXIMUM_TAG_FILTERS`]), repeated once for each.
    pub tag: Vec<String>,
    /// What the list is ordered by: the creation time by default; the
    /// price is the one it pays a month now ([`InstanceSort`]).
    pub sort: Option<InstanceSort>,
    /// Which way: the newest, costliest, largest or last name first by
    /// default.
    pub order: Option<SortOrder>,
    /// Only those whose deletion waits out its delay (`true`), or those
    /// without one (`false`) (item 267).
    pub delete_scheduled: Option<bool>,
}

impl InstanceListQuery {
    /// The fields in the order a query names them, as serde names them in
    /// its refusals.
    const FIELDS: &'static [&'static str] = &[
        "ids",
        "limit",
        "before",
        "state",
        "busy",
        "location",
        "provider",
        "mode",
        "image",
        "name",
        "tag",
        "sort",
        "order",
        "delete_scheduled",
    ];

    /// The read of the instances `ids` names.
    #[must_use]
    pub fn named(ids: &[Uuid]) -> Self {
        Self {
            ids: Some(comma_separated(ids)),
            ..Self::default()
        }
    }

    /// Whether the query asks for anything but the newest current
    /// instances first: a filter or a sort an older backend refuses.
    #[must_use]
    pub fn narrowed(&self) -> bool {
        !self.state.is_empty()
            || self.busy.is_some()
            || self.location.is_some()
            || self.provider.is_some()
            || self.mode.is_some()
            || self.image.is_some()
            || self.name.is_some()
            || !self.tag.is_empty()
            || self.sort.is_some()
            || self.order.is_some()
            || self.delete_scheduled.is_some()
    }
}

impl Serialize for InstanceListQuery {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(None)?;
        if let Some(ids) = &self.ids {
            map.serialize_entry("ids", ids)?;
        }
        if let Some(limit) = self.limit {
            map.serialize_entry("limit", &limit)?;
        }
        if let Some(before) = self.before {
            map.serialize_entry("before", &before)?;
        }
        for state in &self.state {
            map.serialize_entry("state", state)?;
        }
        if let Some(busy) = self.busy {
            map.serialize_entry("busy", &busy)?;
        }
        if let Some(location) = &self.location {
            map.serialize_entry("location", location)?;
        }
        if let Some(provider) = &self.provider {
            map.serialize_entry("provider", provider)?;
        }
        if let Some(mode) = self.mode {
            map.serialize_entry("mode", &mode)?;
        }
        if let Some(image) = &self.image {
            map.serialize_entry("image", image)?;
        }
        if let Some(name) = &self.name {
            map.serialize_entry("name", name)?;
        }
        for tag in &self.tag {
            map.serialize_entry("tag", tag)?;
        }
        if let Some(sort) = self.sort {
            map.serialize_entry("sort", &sort)?;
        }
        if let Some(order) = self.order {
            map.serialize_entry("order", &order)?;
        }
        if let Some(scheduled) = self.delete_scheduled {
            map.serialize_entry("delete_scheduled", &scheduled)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for InstanceListQuery {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = InstanceListQuery;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("struct InstanceListQuery")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                // Each field once, but `state` and `tag`, which repeat; a parameter
                // it does not know is refused, as the list always did.
                fn once<T, E: serde::de::Error>(
                    slot: &mut Option<T>,
                    name: &'static str,
                    value: T,
                ) -> Result<(), E> {
                    if slot.is_some() {
                        return Err(E::duplicate_field(name));
                    }
                    *slot = Some(value);
                    Ok(())
                }
                let mut query = InstanceListQuery::default();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "ids" => once(&mut query.ids, "ids", map.next_value()?)?,
                        "limit" => once(&mut query.limit, "limit", map.next_value()?)?,
                        "before" => once(&mut query.before, "before", map.next_value()?)?,
                        "state" => query.state.push(map.next_value()?),
                        "busy" => once(&mut query.busy, "busy", map.next_value()?)?,
                        "location" => once(&mut query.location, "location", map.next_value()?)?,
                        "provider" => once(&mut query.provider, "provider", map.next_value()?)?,
                        "mode" => once(&mut query.mode, "mode", map.next_value()?)?,
                        "image" => once(&mut query.image, "image", map.next_value()?)?,
                        "name" => once(&mut query.name, "name", map.next_value()?)?,
                        "tag" => query.tag.push(map.next_value()?),
                        "sort" => once(&mut query.sort, "sort", map.next_value()?)?,
                        "order" => once(&mut query.order, "order", map.next_value()?)?,
                        "delete_scheduled" => once(
                            &mut query.delete_scheduled,
                            "delete_scheduled",
                            map.next_value()?,
                        )?,
                        other => {
                            return Err(serde::de::Error::unknown_field(
                                other,
                                InstanceListQuery::FIELDS,
                            ));
                        }
                    }
                }
                Ok(query)
            }
        }

        deserializer.deserialize_struct("InstanceListQuery", InstanceListQuery::FIELDS, Visitor)
    }
}

/// A state the account's instance list keeps (`state=` of
/// [`InstanceListQuery`]): each of an instance's states as stored.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum InstanceStateFilter {
    Running,
    Stopped,
    Paused,
    Provisioning,
    PendingPayment,
    Deleting,
    Failed,
    Deleted,
}

impl InstanceStateFilter {
    /// Every filter, in the order a list offers them.
    pub const ALL: [Self; 8] = [
        Self::Running,
        Self::Stopped,
        Self::Paused,
        Self::Provisioning,
        Self::PendingPayment,
        Self::Deleting,
        Self::Failed,
        Self::Deleted,
    ];

    /// The filter that keeps an instance in `state`; none for a state of a
    /// newer release.
    #[must_use]
    pub const fn of(state: InstanceState) -> Option<Self> {
        match state {
            InstanceState::Running => Some(Self::Running),
            InstanceState::Stopped => Some(Self::Stopped),
            InstanceState::Paused => Some(Self::Paused),
            InstanceState::Provisioning => Some(Self::Provisioning),
            InstanceState::PendingPayment => Some(Self::PendingPayment),
            InstanceState::Deleting => Some(Self::Deleting),
            InstanceState::Failed => Some(Self::Failed),
            InstanceState::Deleted => Some(Self::Deleted),
            InstanceState::Unknown => None,
        }
    }

    /// The filter as a query parameter names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Paused => "paused",
            Self::Provisioning => "provisioning",
            Self::PendingPayment => "pending_payment",
            Self::Deleting => "deleting",
            Self::Failed => "failed",
            Self::Deleted => "deleted",
        }
    }
}

/// Which hosts the instances a list keeps are on (`mode=` of
/// [`InstanceListQuery`]), in [`crate::hypervisor::HostMode`]'s words: a
/// home host behind a gateway, or a cloud host.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostModeFilter {
    HomeGateway,
    CloudRouted,
}

impl HostModeFilter {
    /// The filter as a query parameter names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HomeGateway => "home_gateway",
            Self::CloudRouted => "cloud_routed",
        }
    }
}

/// What the account's instance list is ordered by (`sort=` of [`InstanceListQuery`]): the creation
/// time; the price a month the instance pays now, as its `pricing.current` sums it (its base price
/// with the price changes in effect, a home instance's gateway base price and a cloud instance's
/// address price), which an account of more than [`MAXIMUM_PRICE_SORTED_INSTANCES`] current
/// instances is refused; the size (its vCPUs, then its RAM, then its root disk); or the name (what
/// the renter calls the instance, its hostname unless renamed), in any case, by its bytes. Ties
/// follow the sort's direction by the creation time, then the ID. Older releases sorted by the
/// base price the instance was rented at.
///
/// `estimate` orders by the monthly estimate ([`InstanceView::monthly_estimate_microusd`]): the
/// instance's projected 30 days, as its usage projection totals it, refreshed once a day; an
/// instance without one yet, and a deleted or failed one, by its price a month as `price` works it
/// out. It is refused past [`MAXIMUM_PRICE_SORTED_INSTANCES`] as `price` is. Older backends do not
/// know it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum InstanceSort {
    Age,
    Price,
    Size,
    Name,
    Estimate,
}

/// The most current (not deleted) instances an account may have for
/// its list to be sorted by price ([`InstanceSort::Price`]).
pub const MAXIMUM_PRICE_SORTED_INSTANCES: u32 = 10_000;

impl InstanceSort {
    /// The sort as a query names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Age => "age",
            Self::Price => "price",
            Self::Size => "size",
            Self::Name => "name",
            Self::Estimate => "estimate",
        }
    }

    /// Whether the sort works out a figure for every instance the list keeps at each read
    /// (`price` and `estimate`), which an account of more than
    /// [`MAXIMUM_PRICE_SORTED_INSTANCES`] instances is refused.
    #[must_use]
    pub const fn priced(self) -> bool {
        matches!(self, Self::Price | Self::Estimate)
    }
}

/// The most bytes a name prefix of [`InstanceListQuery`] has: as many as
/// the longest name ([`valid_hostname`]).
pub const MAXIMUM_NAME_PREFIX_BYTES: usize = 253;

/// `prefix` as the instance list's name filter reads it: in lower case, 1
/// to [`MAXIMUM_NAME_PREFIX_BYTES`] letters, digits, hyphens and dots, the
/// characters of a name; None for anything else, which no name starts
/// with.
#[must_use]
pub fn name_prefix(prefix: &str) -> Option<String> {
    let prefix = prefix.to_ascii_lowercase();
    (!prefix.is_empty()
        && prefix.len() <= MAXIMUM_NAME_PREFIX_BYTES
        && prefix.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.'
        }))
    .then_some(prefix)
}

/// A provider of the account's instances, as the instance list's provider
/// filter offers it (`GET /v1/instances/providers`,
/// `ListInstanceProviders`): its alias, which the filter takes, and its
/// name.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceProviderView {
    pub provider_id: Uuid,
    /// The provider's alias (its owner's account alias, `gh-…`).
    pub alias: String,
    pub name: String,
}

/// A location of the account's instances, as the instance list's
/// location filter offers it (`GET /v1/instances/locations`,
/// `ListInstanceLocations`): its code, which the filter takes, its name
/// and its country.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceLocationView {
    pub location: String,
    pub display_name: String,
    pub country_code: String,
}

/// A system the account's instances run, as the instance list's system
/// filter offers it (`GET /v1/instances/systems`, `ListInstanceSystems`):
/// a catalog image on a VM's root disk or a stock image a container runs,
/// by its slug, which the filter takes, and its name (a stock image the
/// platform no longer lists by its slug).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceSystemView {
    pub slug: String,
    pub display_name: String,
}

/// The query of `GET /v1/instances/{id}/usage` (`GetInstanceUsage`), each
/// field a parameter of its name: a page of one instance's readings at a
/// resolution. The backend ignores a parameter it does not know and
/// refuses a value it cannot read (400, `invalid_query`), a resolution it
/// does not have among them; serialized, absent fields are left out, in
/// the order of the fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct UsageQuery {
    /// `current` (the newest reading, while the instance runs and its
    /// host's metrics are live), `15m` (the default), `daily` (the first
    /// page led by today so far, `in_progress`) or `monthly` (each UTC
    /// month's days summed, today's included, at most 12 months a page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    /// Where the page starts: the `next_cursor` of the page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// How many, 1 to 200; 50 by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl UsageQuery {
    /// The first page at `resolution`.
    #[must_use]
    pub fn at(resolution: &str) -> Self {
        Self {
            resolution: Some(resolution.to_owned()),
            ..Self::default()
        }
    }
}

/// The query of `GET /v1/instances/current-usage`
/// (`ListInstancesCurrentUsage`): the instances whose current reading to
/// read, 1 to 100 IDs separated by commas. The backend refuses a parameter
/// it does not know, and the query without `ids` (400, `invalid_query`).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentUsageQuery {
    pub ids: String,
}

impl CurrentUsageQuery {
    /// The read of the instances `ids` names.
    #[must_use]
    pub fn named(ids: &[Uuid]) -> Self {
        Self {
            ids: comma_separated(ids),
        }
    }
}

/// The query of `GET /v1/instances/{id}/console-log`
/// (`GetInstanceConsoleLog`). The backend refuses a parameter it does not
/// know and a value it cannot read (400, `invalid_query`); serialized, an
/// absent field is left out.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleLogQuery {
    /// The most bytes of the end of the output to return, and of the end
    /// from before the boot: 1 to [`MAXIMUM_CONSOLE_LOG_BYTES`], which is
    /// the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<usize>,
}

/// The query of `GET /v1/jobs` (`ListJobs`), each field a parameter of its
/// name: a page of the account's jobs, newest first, optionally of one
/// instance, in one state or of one kind. The backend refuses a parameter
/// it does not know and a value it cannot read (400, `invalid_query`);
/// serialized, absent fields are left out, in the order of the fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobListQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<JobStateFilter>,
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<JobKind>,
    /// Where the page starts: the `next_cursor` of the page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// How many, 1 to 200; 50 by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// The query of `GET /v1/backups` (`ListBackups`), each field a parameter
/// of its name: a window of the account's backups in the order `sort` and
/// `order` give (the newest first by default), the deleted ones only when
/// asked for, optionally of one instance, in some states and kept in one
/// place. The backend ignores a parameter it does not know and refuses a
/// value it cannot read (400, `invalid_query`); serialized, absent fields
/// are left out, in the order of the fields, and `state` and `tag` are
/// repeated once for each of their values (`state=queued&state=failed`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AccountBackupListQuery {
    /// How many, 1 to 500; 500 by default.
    pub limit: Option<u32>,
    /// The deleted ones too, beside the others; `state` given overrides it.
    pub include_deleted: Option<bool>,
    /// Those listed after this one of the account, in the list's order.
    pub before: Option<Uuid>,
    /// Only the backups of this instance of the account.
    pub instance_id: Option<Uuid>,
    /// Only the backups in these states; every state but deleted when
    /// empty (and deleted too with `include_deleted`).
    pub state: Vec<BackupStateFilter>,
    /// Only the backups kept there.
    pub destination: Option<BackupDestinationFilter>,
    /// Only the backups of the instances that carry every one of these
    /// tags ([`valid_tag`], at most [`MAXIMUM_TAG_FILTERS`]), repeated once
    /// for each.
    pub tag: Vec<String>,
    /// What the list is ordered by: the creation time by default.
    pub sort: Option<BackupSort>,
    /// Which way: the newest, largest or costliest first by default.
    pub order: Option<SortOrder>,
}

impl AccountBackupListQuery {
    /// The fields in the order a query names them, as serde names them in
    /// its refusals.
    const FIELDS: &'static [&'static str] = &[
        "limit",
        "include_deleted",
        "before",
        "instance_id",
        "state",
        "destination",
        "tag",
        "sort",
        "order",
    ];
}

impl Serialize for AccountBackupListQuery {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(None)?;
        if let Some(limit) = self.limit {
            map.serialize_entry("limit", &limit)?;
        }
        if let Some(include_deleted) = self.include_deleted {
            map.serialize_entry("include_deleted", &include_deleted)?;
        }
        if let Some(before) = self.before {
            map.serialize_entry("before", &before)?;
        }
        if let Some(instance_id) = self.instance_id {
            map.serialize_entry("instance_id", &instance_id)?;
        }
        for state in &self.state {
            map.serialize_entry("state", state)?;
        }
        if let Some(destination) = self.destination {
            map.serialize_entry("destination", &destination)?;
        }
        for tag in &self.tag {
            map.serialize_entry("tag", tag)?;
        }
        if let Some(sort) = self.sort {
            map.serialize_entry("sort", &sort)?;
        }
        if let Some(order) = self.order {
            map.serialize_entry("order", &order)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for AccountBackupListQuery {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = AccountBackupListQuery;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("struct AccountBackupListQuery")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                // Each field once, but `state` and `tag`, which repeat.
                fn once<T, E: serde::de::Error>(
                    slot: &mut Option<T>,
                    name: &'static str,
                    value: T,
                ) -> Result<(), E> {
                    if slot.is_some() {
                        return Err(E::duplicate_field(name));
                    }
                    *slot = Some(value);
                    Ok(())
                }
                let mut query = AccountBackupListQuery::default();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "limit" => once(&mut query.limit, "limit", map.next_value()?)?,
                        "include_deleted" => once(
                            &mut query.include_deleted,
                            "include_deleted",
                            map.next_value()?,
                        )?,
                        "before" => once(&mut query.before, "before", map.next_value()?)?,
                        "instance_id" => {
                            once(&mut query.instance_id, "instance_id", map.next_value()?)?;
                        }
                        "state" => query.state.push(map.next_value()?),
                        "destination" => {
                            once(&mut query.destination, "destination", map.next_value()?)?;
                        }
                        "tag" => query.tag.push(map.next_value()?),
                        "sort" => once(&mut query.sort, "sort", map.next_value()?)?,
                        "order" => once(&mut query.order, "order", map.next_value()?)?,
                        _ => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(query)
            }
        }

        deserializer.deserialize_struct(
            "AccountBackupListQuery",
            AccountBackupListQuery::FIELDS,
            Visitor,
        )
    }
}

/// A state the account's backup list keeps (`state=` of
/// [`AccountBackupListQuery`]): each of a backup's states but the
/// transitional ones, which `in_progress` keeps together (staging,
/// uploading, restoring and deleting).
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum BackupStateFilter {
    Queued,
    InProgress,
    Available,
    Failed,
    Lost,
    Deleted,
}

impl BackupStateFilter {
    /// Every filter, in the order a list offers them.
    pub const ALL: [Self; 6] = [
        Self::Queued,
        Self::InProgress,
        Self::Available,
        Self::Failed,
        Self::Lost,
        Self::Deleted,
    ];

    /// The filter that keeps a backup in `state`; none for a state of a
    /// newer release.
    #[must_use]
    pub const fn of(state: BackupState) -> Option<Self> {
        match state {
            BackupState::Queued => Some(Self::Queued),
            BackupState::Staging
            | BackupState::Uploading
            | BackupState::Restoring
            | BackupState::Deleting => Some(Self::InProgress),
            BackupState::Available => Some(Self::Available),
            BackupState::Failed => Some(Self::Failed),
            BackupState::Lost => Some(Self::Lost),
            BackupState::Deleted => Some(Self::Deleted),
            BackupState::Unknown => None,
        }
    }

    /// The filter as a query names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::InProgress => "in_progress",
            Self::Available => "available",
            Self::Failed => "failed",
            Self::Lost => "lost",
            Self::Deleted => "deleted",
        }
    }
}

/// Where the backups a list keeps are (`destination=` of
/// [`AccountBackupListQuery`]): hosted by GhostRack, or local on their
/// instance's host.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupDestinationFilter {
    Hosted,
    Local,
}

impl BackupDestinationFilter {
    /// The filter as a query names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hosted => "hosted",
            Self::Local => "local",
        }
    }
}

/// What the account's backup list is ordered by (`sort=` of
/// [`AccountBackupListQuery`]): the creation time, the size, or what the
/// backup's storage costs a month. A backup without a size yet comes after
/// the others by size or by cost, either way, newest first.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum BackupSort {
    Age,
    Size,
    Cost,
}

impl BackupSort {
    /// The sort as a query names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Age => "age",
            Self::Size => "size",
            Self::Cost => "cost",
        }
    }
}

/// Which way a list is sorted (`order=`): ascending, the oldest, smallest
/// or cheapest first, or descending. Ties follow the same way.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SortOrder {
    Asc,
    Desc,
}

impl SortOrder {
    /// The order as a query names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }

    /// The other way.
    #[must_use]
    pub const fn reversed(self) -> Self {
        match self {
            Self::Asc => Self::Desc,
            Self::Desc => Self::Asc,
        }
    }
}

/// The query of `GET /v1/instances/{id}/backups` (`ListInstanceBackups`):
/// the deleted backups are left out unless asked for. The backend ignores
/// a parameter it does not know and refuses a value it cannot read (400,
/// `invalid_query`); serialized, an absent field is left out.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupListQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_deleted: Option<bool>,
}

/// The query of `GET /v1/provider/earnings/totals`
/// (`ProviderEarningsTotals`), each field a parameter of its name: a page
/// of what the account's providers earned each period, 50 periods a page,
/// ending at the newest with earnings before the cursor. The backend
/// refuses a parameter it does not know, the query without `period`, and
/// a value it cannot read (400, `invalid_query`); serialized, an absent
/// cursor is left out, after the period.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EarningsTotalsQuery {
    pub period: TotalsPeriod,
    /// Where the page starts: the `next_cursor` of the page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// The query of `GET /v1/provider/hosts` (`ListProviderHosts`), each field
/// a parameter of its name: a window of the provider's hosts by label, or
/// with `ids` those it names, or with `for_pool` the hosts a pool may serve
/// (cloud hosts neither retired nor offline), at `location` when given.
/// The backend refuses a parameter it does not know and a value it cannot
/// read (400, `invalid_query`), `ids` beside any other, and `location`
/// without `for_pool`; serialized, absent fields are left out, in the
/// order of the fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderHostListQuery {
    /// The hosts to read: 1 to 100 IDs separated by commas
    /// ([`ProviderHostListQuery::named`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ids: Option<String>,
    /// How many, 1 to 1000; 1000 by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Those listed after this one of the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Uuid>,
    /// Only the hosts a pool may serve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_pool: Option<bool>,
    /// Of those, the hosts at this location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

impl ProviderHostListQuery {
    /// The read of the hosts `ids` names.
    #[must_use]
    pub fn named(ids: &[Uuid]) -> Self {
        Self {
            ids: Some(comma_separated(ids)),
            ..Self::default()
        }
    }
}

/// The query of `GET /v1/provider/hosts/{id}/metrics`
/// (`GetProviderHostMetrics`) and of
/// `GET /v1/provider/hosts/{id}/instances/{instance}/usage`
/// (`GetProviderHostInstanceUsage`), each field a parameter of its name: a
/// page of the host's metrics, or of one rental's usage, at a resolution.
/// The backend ignores a parameter it does not know and refuses a value it
/// cannot read (400, `invalid_query`), a resolution it does not have among
/// them; serialized, absent fields are left out, in the order of the
/// fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct HostMetricsQuery {
    /// `current`, `15m` (the default), `daily` (the first page led by
    /// today so far, `in_progress`) or `monthly` (each UTC month's days
    /// summed, today's included, at most 12 months a page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    /// Where the page starts: the `next_cursor` of the page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// How many, 1 to 200; 50 by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl HostMetricsQuery {
    /// The page at `resolution` from `cursor` (the first without one).
    #[must_use]
    pub fn at(resolution: &str, cursor: Option<&str>) -> Self {
        Self {
            resolution: Some(resolution.to_owned()),
            cursor: cursor.map(str::to_owned),
            limit: None,
        }
    }
}

/// The query of `GET /v1/provider/ip-pools` (`ListIpPools`): the pools
/// with every address, or with `addresses=false` only their counts. The
/// backend refuses a parameter it does not know and a value it cannot read
/// (400, `invalid_query`); serialized, an absent field is left out.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IpPoolListQuery {
    /// False: the pools with their counts, without their addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addresses: Option<bool>,
}

impl IpPoolListQuery {
    /// The pools with their counts, without their addresses.
    #[must_use]
    pub const fn counts() -> Self {
        Self {
            addresses: Some(false),
        }
    }
}

/// The query of `GET /v1/provider/ip-pools/{id}` (`GetIpPool`): a window
/// of the pool's addresses. Unknown parameters, unreadable values and a
/// limit outside its range receive 400 `invalid_query`. Serialization omits
/// absent fields and preserves field order for the API's diagnostic.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IpPoolQuery {
    /// The addresses after this one, by address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<std::net::Ipv4Addr>,
    /// How many addresses, 1 to the most a pool holds (and so all of them
    /// by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Include the provider's rentals holding addresses in this window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_rentals: Option<bool>,
}

/// The query of `GET /v1/provider/incidents` (`ListIncidents`), each field
/// a parameter of its name: the account's providers' incidents in triage
/// order, of one state and one severity when given. The backend refuses a
/// parameter it does not know and a value it cannot read (400,
/// `invalid_query`), a state or severity it does not know among them;
/// `limit` (100 by default) is held to 1 to 500. Serialized, absent fields
/// are left out, in the order of the fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentListQuery {
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub state: Option<ProviderIncidentState>,
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub severity: Option<ProviderIncidentSeverity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
}

/// The query of `GET /v1/support/tickets` (`ListTickets`): the account's
/// tickets, newest change first, or with `all` the support queue of every
/// account in its order (operators only; other accounts receive 403).
/// `state` filters by state; `limit` defaults to 100 and is held to 1 to 500.
/// Unknown parameters and unreadable values receive 400 `invalid_query`.
/// Serialization omits absent fields and false `all`, preserving field order
/// for the API's diagnostic.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TicketListQuery {
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub state: Option<SupportTicketState>,
    /// The queue of every account, for the operator.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
}

impl TicketListQuery {
    /// The support queue of every account, of `state` when given.
    #[must_use]
    pub const fn queue(state: Option<SupportTicketState>) -> Self {
        Self {
            state,
            all: true,
            limit: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct LocationView {
    pub location: String,
    pub display_name: String,
    pub country_code: String,
    pub continent_code: String,
    pub latitude: f64,
    pub longitude: f64,
}

/// A drive behind a hardware RAID controller, whose array a root pool
/// lists as one disk: its model, transport and verified media.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RaidDriveView {
    pub model: String,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotational: Option<bool>,
}

/// One host's root pool drives, and its room for the offering, in an
/// offering's detail.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfferingHostStorage {
    pub host_id: Uuid,
    pub storage_devices: Vec<StorageDeviceInventory>,
    /// The host's drives behind its RAID controller, where this pool is on
    /// an array; the same for each such pool of the host. Empty where the
    /// controller passes its drives through, and from older backends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raid_drives: Vec<RaidDriveView>,
    /// How many instances of the offering this pool of the host admits of
    /// the host's count, counted as [`OfferingView::available_instances`]
    /// is: a host's entries sum to its count, and every host's to the
    /// offering's. At least one for an entry the offering lists. Absent (0)
    /// from older backends.
    #[serde(default)]
    pub available_instances: u32,
    /// The root pool these drives are, where the host has two or more pools
    /// in the offering (item 257, D4): an opaque ID, the same for the pool
    /// in every offering; absent otherwise, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_pool_id: Option<Uuid>,
    /// Largest paid factor available for Dedicated IP and Shared IPv4, respectively.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_bandwidth_factors: Option<[u8; 2]>,
    /// The largest storage-aligned root disk a new instance of the offering
    /// can have on this pool now; absent when only the standard disk, and
    /// from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_max_bytes: Option<u64>,
    /// Whether the host can shrink a copy onto a disk smaller than its
    /// source's. Absent (false) where not, and from older backends.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shrinks_copies: bool,
}

/// A platform-managed runtime and the largest root on its qualified node.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfferingHostRuntime {
    pub host_id: Uuid,
    pub runtime: ContainerRuntime,
    pub root_disk_max_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[allow(clippy::struct_excessive_bools)] // A wire format of flags.
pub struct OfferingView {
    /// `of2_` and 22 base64url characters, naming this offering's exact
    /// terms. Capacity is checked again when an instance is created.
    pub offering_id: String,
    pub provider_id: Uuid,
    pub provider_name: String,
    /// The provider's short public name, its owner's account alias, such
    /// as `gh-abcdefgh`. Absent from older backends.
    #[serde(default)]
    pub provider_alias: String,
    /// The provider's approved HTTPS website.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_website_url: Option<String>,
    pub host_mode: HostMode,
    /// Lowest configured upload speed among this offering's hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_uplink_mbit: Option<u32>,
    pub location: String,
    pub location_name: String,
    pub country_code: String,
    pub continent_code: String,
    pub measured_latency_ms: Option<u32>,
    /// Best network test readings across the offering's hosts, or absent
    /// when no host has a current result.
    #[serde(default)]
    pub network: Option<NetworkTestSummaryView>,
    /// Hosts behind this offering, for the per-host network test detail view.
    #[serde(default)]
    pub host_ids: Vec<Uuid>,
    /// Managed runtimes supported on a host and its qualified storage pair.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_container_runtimes: Vec<OfferingHostRuntime>,
    /// The distinct hardware of the hosts behind this offering, at most
    /// four. Only `GET /v1/catalog/offerings/{offering_id}` carries them;
    /// the list answers them empty and has `memory_profiles` instead.
    #[serde(default)]
    pub hardware_profiles: Vec<crate::hypervisor::HardwareDetails>,
    /// The memory of each hardware profile, in the same order: what the
    /// lists show of the hosts' RAM. Absent from older backends.
    #[serde(default)]
    pub memory_profiles: Vec<MemoryProfile>,
    #[serde(default)]
    pub cpu_benchmark: Option<CpuBenchmarkView>,
    #[serde(default)]
    pub provider_rating_millistars: Option<u32>,
    #[serde(default)]
    pub provider_review_count: u32,
    /// What the provider holds as a security deposit, less what it is
    /// withdrawing; absent when none and from older backends (item 243).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_security_deposit_microusd: Option<u64>,
    pub cpu_model: String,
    /// The highest x86-64 level (1 to 4) among the hosts the offering
    /// lists, a host that never reported one counting as 1: an image of a
    /// higher level ([`ImageView::x86_64_level`]) does not run on it.
    /// Absent from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_x86_64_level: Option<u8>,
    /// The lowest x86-64 level (1 to 4) among all the offering's hosts, a
    /// host that never reported one counting as 1: the level every rental
    /// of it gets. Absent from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_minimum_x86_64_level: Option<u8>,
    /// The memory technology every memory module of every host of the
    /// offering reports, upper-cased (`DDR4`); absent where hosts or
    /// modules differ, a host reports no module or `Unknown`, and from
    /// older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_technology: Option<String>,
    /// Whether every host of the offering has error-correcting memory: its
    /// kernel reports EDAC memory controllers. Absent (false) otherwise and
    /// from older backends.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub memory_ecc: bool,
    pub cpu_tier: CpuTier,
    pub vcpu_count: u32,
    pub memory_bytes: u64,
    pub root_disk_bytes: u64,
    /// What the offering can be rented as, a VM first: a VM where its size
    /// has the platform's minimum memory and root disk of a VM
    /// (`minimum_instance_memory_bytes`, `minimum_instance_disk_bytes`)
    /// and a tier a VM takes (Shared 1x, 2x or 4x), a container
    /// instance where it has their minimums
    /// (`minimum_container_memory_bytes`, `minimum_container_disk_bytes`).
    /// The renter chooses; the host, size and prices are the same. Absent
    /// from older backends, whose offerings are all a VM's.
    #[serde(default)]
    pub kinds: Vec<InstanceKind>,
    /// What the offering is shown and created as unless the renter chooses
    /// otherwise: a container instance where it is one only, or where its
    /// memory is below `container_default_below_memory_bytes` or its root
    /// disk below `container_default_below_disk_bytes`; a VM otherwise.
    /// The API itself creates a VM where a request names no kind. Absent
    /// from older backends.
    #[serde(default)]
    pub default_kind: Option<InstanceKind>,
    pub root_storage_backend: StorageBackend,
    /// The levels of the Linux software RAID below the root storage.
    pub software_raid_levels: Vec<String>,
    /// The levels of the arrays of hardware RAID controllers below the root
    /// storage: `raid1`, or `raid` where the controller does not tell the
    /// level. Such an array is one of `storage_devices`, with the transport
    /// `raid`; the drives behind it are not listed.
    #[serde(default)]
    pub hardware_raid_levels: Vec<String>,
    /// The first contributing host's root pool drives, or the selected
    /// host's when filtered by `host_id`. Every host behind this offering
    /// has drives of the same classes
    /// ([`StorageDeviceInventory::class`]), as many, and the same RAID
    /// levels; their models and sizes may differ, and
    /// `host_storage_devices` lists each host's.
    pub storage_devices: Vec<StorageDeviceInventory>,
    /// Each host's root pool drives, in the order of `host_ids`. Only
    /// `GET /v1/catalog/offerings/{offering_id}` carries them; the list
    /// answers them empty. Absent from older backends.
    #[serde(default)]
    pub host_storage_devices: Vec<OfferingHostStorage>,
    /// Per-instance root-disk I/O limits derived from the offering's root
    /// pool class, RAID layout, and CPU share. Absent from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_limits: Option<crate::hypervisor::InstanceIoLimits>,
    pub base_price_microusd_per_month: u64,
    pub full_utilization_price_microusd_per_month: u64,
    /// What a cloud offering's rental pays a month for its address of its
    /// own, beside its base price, or, where its hosts have no address left
    /// for it, for its shared IP (the `shared_ip` entry of
    /// `network_prices`); 0 for a home offering, whose rentals pay their
    /// gateway. Absent from older backends.
    #[serde(default)]
    pub address_microusd_per_month: u64,
    /// User-visible traffic rates. Cloud offerings contain an entry without
    /// a gateway tier, the provider's price, while an instance gets an
    /// address of its own, and an entry of the shared IP tier while it can
    /// share its host's address instead, whose monthly base is 0
    /// (the host's fixed price includes it; its traffic is the provider's); home
    /// offerings contain one entry for each selectable gateway tier, the
    /// tier's price.
    pub network_prices: Vec<NetworkPriceView>,
    /// For a home offering, the locations with a shared gateway that has
    /// room for a Dedicated IPv4 instance, the closest to the host first,
    /// of which the instance's creation may choose one
    /// (`gateway_location`). Without a choice the preselected one is taken:
    /// the closest whose path from the host crosses no bottleneck. If none
    /// is preselected, Dedicated IPv4 requires an explicit location.
    #[serde(default)]
    pub gateway_locations: Vec<GatewayLocationView>,
    /// For a home offering, the gateway tiers its location has that take
    /// no new instance now: Dedicated gateway while the gateway pool is at its
    /// instance quota, shared IP where gateways near that take slices have
    /// none free for an instance that names no location (one whose path
    /// crosses no bottleneck). They are not in `network_prices`. Absent
    /// from older backends.
    #[serde(default)]
    pub full_gateway_tiers: Vec<GatewayTier>,
    /// For an offering whose `network_prices` or `full_gateway_tiers` list
    /// the shared IP tier, the public ports a shared IP instance gets
    /// forwarded. Absent from older backends and otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_ip_ports: Option<u16>,
    /// The monthly shared IP charge beside the offering's base price,
    /// even when `network_prices` does not currently list shared IP: 0 on a
    /// cloud host, where it is included; on a home host, the applicable gateway
    /// shared IP price. Used by the Capacity list ([`IpChoice::SharedReference`]).
    /// Absent from older backends.
    #[serde(default)]
    pub shared_ip_reference_microusd_per_month: Option<u64>,
    /// Which backups of this offering's root every host behind it has room
    /// for while no other backups, in progress or stored, hold that room;
    /// the renter cannot choose the host. Absent from older backends.
    #[serde(default)]
    pub backup_limits: Option<OfferingBackupLimitsView>,
    pub sla_target_basis_points: u32,
    pub sla_credit_multiplier: u32,
    /// Number of equivalent physical hosts that can currently admit this configuration.
    pub available_hosts: u32,
    /// How many instances of this offering the platform could admit now,
    /// one after the other, if nothing else were rented meanwhile: the sum
    /// over its hosts of the room each has for this size alone (CPU shares
    /// and RAM per NUMA node, the root pool once per host). A cloud host
    /// that lists the size only through an address of its own counts no
    /// more than its free addresses take, the last one kept for the largest
    /// size (so a smaller size has one address fewer); a shared IP's slices
    /// and a home location's gateway room are not counted. With the
    /// catalog's `host_id` filter it is that host's count alone. As fresh
    /// as the catalog's snapshot; admission still checks a host's room at
    /// creation. Absent (0) from older backends.
    #[serde(default)]
    pub available_instances: u32,
    /// Charged once from the unlocked balance when an instance is created
    /// from this offering, from an image or a backup, and refunded when the
    /// creation fails on the platform's side.
    #[serde(default)]
    pub instance_creation_charge_microusd: u64,
    /// Held, not charged, while an instance of this offering exists, with a
    /// month of a cloud offering's address price. A home instance also
    /// holds its gateway tier's monthly base charge.
    #[serde(default)]
    pub balance_reservation_microusd: u64,
    /// Whether a limited trial may rent this size with a shared IP. Any
    /// operator-owned size or up to two vCPUs from an approved provider
    /// owned by another account qualifies. The rental's admission decides.
    /// Absent from older backends.
    #[serde(default)]
    pub trial_eligible: bool,
    /// On a private host: only its provider and the accounts it allows see and rent it, so it is in
    /// no anonymous read; the catalog adds it to the reads of an account it allows, marked so.
    /// Absent (false) on every other offering, and from older backends.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// Whether a new instance of this offering gets a public IPv6 beside
    /// its IPv4, whichever address it takes: every host behind it, or its
    /// gateway location for a home offering, has an active IPv6 prefix.
    /// Absent (false) from older backends.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv6: bool,
    /// The larger root disks offered by default that a host of the offering
    /// has room for now ([`crate::root_disk::root_disk_choices`]). Only
    /// `GET /v1/catalog/offerings/{offering_id}` carries them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub root_disk_options: Vec<RootDiskOption>,
    /// Smaller root disks offered by default. Only the offering detail carries them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub root_disk_discounts: Vec<RootDiskDiscount>,
    /// Sold disk minimums for custom quotes, by kind. Only the offering detail carries them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_floors: Option<RootDiskFloors>,
    /// The exact price of a byte of root disk above or below standard. Only the offering detail carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_rate: Option<RootDiskRate>,
    /// The least an instance holds of the balance, and the days of its base
    /// price it holds otherwise
    /// ([`crate::root_disk::instance_balance_reservation_microusd`]);
    /// carried as `root_disk_options` are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_instance_reservation_microusd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_reservation_days: Option<u32>,
    /// The verified physical interface shared by all of the offering's
    /// backing devices, present only when every pool agrees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_interface: Option<String>,
}

/// A smaller root disk available for an offering.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RootDiskDiscount {
    pub root_disk_bytes: u64,
    pub discount_microusd_per_month: u64,
    pub discount_reservation_microusd: u64,
    #[serde(default)]
    pub local_backups: bool,
    pub kinds: Vec<InstanceKind>,
}

/// The runtime sold disk floors for the kinds an offering supports.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RootDiskFloors {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<u64>,
}

/// A continent a builder may be placed on, by its name.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Continent {
    Africa,
    Antarctica,
    Asia,
    Europe,
    NorthAmerica,
    Oceania,
    SouthAmerica,
}

impl Continent {
    pub const ALL: [Self; 7] = [
        Self::Africa,
        Self::Antarctica,
        Self::Asia,
        Self::Europe,
        Self::NorthAmerica,
        Self::Oceania,
        Self::SouthAmerica,
    ];

    /// The name a [`BuilderPlace`] is written with.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Africa => "africa",
            Self::Antarctica => "antarctica",
            Self::Asia => "asia",
            Self::Europe => "europe",
            Self::NorthAmerica => "north-america",
            Self::Oceania => "oceania",
            Self::SouthAmerica => "south-america",
        }
    }

    /// The code of [`OfferingView::continent_code`].
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Africa => "AF",
            Self::Antarctica => "AN",
            Self::Asia => "AS",
            Self::Europe => "EU",
            Self::NorthAmerica => "NA",
            Self::Oceania => "OC",
            Self::SouthAmerica => "SA",
        }
    }
}

/// Where a builder may run: a location, a country or a continent. Read from
/// text in any case: a continent's name (`europe`, or `EU`, which is no
/// country's code), any other two letters as a country (`DE`), anything else
/// as a location's code (`eu-fra`). A continent's name wins over a location
/// code spelled the same. Written and serialized in its canonical form.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub enum BuilderPlace {
    /// A location's code, in lower case.
    Location(String),
    /// A country's two letters, in upper case.
    Country(String),
    Continent(Continent),
}

impl BuilderPlace {
    /// Whether `offering` is there.
    #[must_use]
    pub fn admits(&self, offering: &OfferingView) -> bool {
        match self {
            Self::Location(code) => *code == offering.location,
            Self::Country(code) => *code == offering.country_code,
            Self::Continent(continent) => continent.code() == offering.continent_code,
        }
    }
}

/// Text that names no [`BuilderPlace`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "a location is a location code such as eu-fra, a country code such as DE, or a continent such as europe"
)]
pub struct InvalidBuilderPlace;

impl std::str::FromStr for BuilderPlace {
    type Err = InvalidBuilderPlace;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let lower = text.to_ascii_lowercase();
        if lower == "eu" {
            return Ok(Self::Continent(Continent::Europe));
        }
        if let Some(continent) = Continent::ALL
            .into_iter()
            .find(|continent| continent.name() == lower)
        {
            return Ok(Self::Continent(continent));
        }
        if lower.len() == 2 && lower.bytes().all(|byte| byte.is_ascii_lowercase()) {
            return Ok(Self::Country(lower.to_ascii_uppercase()));
        }
        if (2..=64).contains(&lower.len())
            && lower
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Ok(Self::Location(lower));
        }
        Err(InvalidBuilderPlace)
    }
}

impl std::fmt::Display for BuilderPlace {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Location(code) | Self::Country(code) => code,
            Self::Continent(continent) => continent.name(),
        })
    }
}

impl TryFrom<String> for BuilderPlace {
    type Error = InvalidBuilderPlace;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<BuilderPlace> for String {
    fn from(place: BuilderPlace) -> Self {
        place.to_string()
    }
}

/// The memory modules of one hardware profile, identical ones grouped.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct MemoryProfile {
    /// Ordered by size, the largest first, then technology and speed.
    pub modules: Vec<MemoryModules>,
}

/// `count` memory modules of the same technology, size and speed.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct MemoryModules {
    pub count: u32,
    pub size_bytes: u64,
    /// As the host reports it: `DDR4`, or `Unknown`.
    pub technology: String,
    #[serde(default)]
    pub configured_speed_mts: Option<u32>,
}

impl MemoryProfile {
    /// The memory of a host's hardware report, identical modules counted.
    #[must_use]
    pub fn of(hardware: &crate::hypervisor::HardwareDetails) -> Self {
        let mut modules: Vec<MemoryModules> = Vec::new();
        for device in &hardware.memory_devices {
            match modules.iter_mut().find(|group| {
                group.size_bytes == device.size_bytes
                    && group.technology == device.technology
                    && group.configured_speed_mts == device.configured_speed_mts
            }) {
                Some(group) => group.count = group.count.saturating_add(1),
                None => modules.push(MemoryModules {
                    count: 1,
                    size_bytes: device.size_bytes,
                    technology: device.technology.clone(),
                    configured_speed_mts: device.configured_speed_mts,
                }),
            }
        }
        modules.sort_by(|left, right| {
            right
                .size_bytes
                .cmp(&left.size_bytes)
                .then_with(|| left.technology.cmp(&right.technology))
                .then_with(|| left.configured_speed_mts.cmp(&right.configured_speed_mts))
        });
        Self { modules }
    }
}

impl OfferingView {
    /// Maximum managed root size on a host allowed by the caller's scope.
    #[must_use]
    pub fn managed_root_disk_max(
        &self,
        runtime: ContainerRuntime,
        takes_host: impl Fn(Uuid) -> bool,
    ) -> Option<u64> {
        if !runtime.known_managed() {
            return None;
        }
        self.managed_container_runtimes
            .iter()
            .filter(|hint| hint.runtime == runtime && takes_host(hint.host_id))
            .map(|hint| hint.root_disk_max_bytes)
            .max()
    }

    /// Stock-image placement facts available to the catalog and rent form.
    #[must_use]
    pub fn takes_stock_image(
        &self,
        image: &ContainerImageView,
        root_disk_bytes: u64,
        takes_host: impl Fn(Uuid) -> bool,
    ) -> bool {
        self.memory_bytes >= image.minimum_memory_bytes
            && root_disk_bytes >= image.minimum_disk_bytes.unwrap_or_default()
            && self.host_x86_64_level.unwrap_or(1) >= image.x86_64_level
            && (image.runtime.linux_controls()
                || self
                    .managed_root_disk_max(image.runtime, takes_host)
                    .is_some_and(|maximum| maximum >= root_disk_bytes))
    }

    /// Refresh the displayed interface using every pool of the selected
    /// hosts. The representative pool remains available for its classes.
    pub fn refresh_storage_interface(&mut self, takes_host: impl Fn(Uuid) -> bool) {
        self.storage_interface = crate::hypervisor::common_storage_interface(
            self.host_storage_devices
                .iter()
                .filter(|pool| takes_host(pool.host_id))
                .flat_map(|pool| &pool.storage_devices),
        )
        .map(str::to_owned);
    }

    /// Root disk media classes for summaries, without interface names.
    #[must_use]
    pub fn drive_kinds(&self, separator: &str) -> Option<String> {
        crate::hypervisor::drive_kinds_with_interface(&self.storage_devices, None, separator)
    }

    /// A current exact paid quote for the requested address and any pinned host.
    #[must_use]
    pub fn cloud_bandwidth_offer(
        &self,
        gateway_tier: Option<GatewayTier>,
        quote: CloudBandwidthQuote,
        host_id: Option<Uuid>,
    ) -> Option<CloudBandwidthOffer> {
        if let Some(host_id) = host_id {
            let address = usize::from(gateway_tier == Some(GatewayTier::SharedIp));
            if !self.host_storage_devices.iter().any(|host| {
                host.host_id == host_id
                    && host
                        .cloud_bandwidth_factors
                        .is_some_and(|tiers| tiers[address] >= quote.factor)
            }) {
                return None;
            }
        }
        self.network_prices
            .iter()
            .find(|network| network.gateway_tier == gateway_tier)?
            .cloud_bandwidth_options
            .iter()
            .copied()
            .find(|offer| {
                offer.factor == quote.factor
                    && Some(offer.limit_mbit) == quote.limit_mbit
                    && Some(offer.extra_microusd_per_month) == quote.extra_microusd_per_month
            })
    }

    /// The largest root disk a new instance can have now on `host_id`, or
    /// on any host of the offering: its standard one where none has room
    /// above it.
    #[must_use]
    pub fn largest_root_disk(&self, host_id: Option<Uuid>) -> u64 {
        self.host_storage_devices
            .iter()
            .filter(|host| host_id.is_none_or(|asked| asked == host.host_id))
            .filter_map(|host| host.root_disk_max_bytes)
            .max()
            .unwrap_or(0)
            .max(self.root_disk_bytes)
    }

    /// The advised maximum for this runtime, on the requested host or any
    /// host of the offering. Managed pools may be absent from the generic rows.
    #[must_use]
    pub fn root_disk_max_for(&self, runtime: ContainerRuntime, host: Option<Uuid>) -> Option<u64> {
        match (runtime, host) {
            (ContainerRuntime::Linux, host) => Some(self.largest_root_disk(host)),
            (ContainerRuntime::FreeBsd, Some(host)) => {
                let hints = &self.managed_container_runtimes;
                let first = hints.partition_point(|hint| hint.host_id < host);
                hints[first..]
                    .iter()
                    .take_while(|hint| hint.host_id == host)
                    .filter(|hint| hint.runtime == runtime)
                    .map(|hint| hint.root_disk_max_bytes)
                    .max()
            }
            (ContainerRuntime::FreeBsd, None) => self.managed_root_disk_max(runtime, |_| true),
            (ContainerRuntime::Unknown, _) => None,
        }
    }

    /// What the root disk `root_disk_bytes` adds a month to the base price
    /// and to the price at full CPU, as the backend charges it; `None`
    /// without the rate or for a disk below the standard one.
    #[must_use]
    pub fn root_disk_extra(&self, root_disk_bytes: u64) -> Option<u64> {
        match root_disk_bytes.checked_sub(self.root_disk_bytes)? {
            0 => Some(0),
            extra => self.root_disk_rate?.price(extra),
        }
    }

    /// The smallest sold disk for this kind, when the server supports discounted disks.
    #[must_use]
    pub fn root_disk_floor(&self, kind: InstanceKind) -> Option<u64> {
        let floors = self.root_disk_floors?;
        let floor = match kind {
            InstanceKind::Vm => floors.vm?,
            InstanceKind::Container => floors.container?,
            InstanceKind::Unknown => return None,
        };
        Some(floor.max(minimum_root_disk(self.root_disk_bytes)))
    }

    /// The monthly price adjustment for a disk sold by this server.
    #[must_use]
    pub fn root_disk_adjustment(&self, bytes: u64) -> Option<RootDiskAdjustment> {
        if !crate::root_disk::root_disk_allowed(
            self.root_disk_bytes,
            bytes,
            None,
            crate::root_disk::root_disk_step(self.root_storage_backend),
        ) || (bytes < self.root_disk_bytes && self.root_disk_floors.is_none())
        {
            return None;
        }
        RootDiskAdjustment::new(self.root_disk_rate, self.root_disk_bytes, bytes)
    }

    /// The compute hold after adding paid bandwidth to the adjusted base price.
    #[must_use]
    pub fn compute_reservation(&self, base: u64, bandwidth: u64) -> Option<u64> {
        Some(instance_balance_reservation_microusd(
            self.minimum_instance_reservation_microusd?,
            self.instance_reservation_days?,
            base.checked_add(bandwidth)?,
        ))
    }

    /// What an instance holds of the balance beyond the offering's
    /// `balance_reservation_microusd` when its base price is
    /// `extra_microusd_per_month` more, as admission holds it; `None`
    /// without the platform's reservation values.
    #[must_use]
    pub fn extra_reservation(&self, extra_microusd_per_month: u64) -> Option<u64> {
        let held = |base| {
            Some(instance_balance_reservation_microusd(
                self.minimum_instance_reservation_microusd?,
                self.instance_reservation_days?,
                base,
            ))
        };
        let base = self.base_price_microusd_per_month;
        held(base.saturating_add(extra_microusd_per_month))?.checked_sub(held(base)?)
    }

    /// The memory of each hardware profile: `memory_profiles`, or when
    /// absent, derived from `hardware_profiles` for compatibility.
    #[must_use]
    pub fn memory_summary(&self) -> std::borrow::Cow<'_, [MemoryProfile]> {
        if self.memory_profiles.is_empty() {
            std::borrow::Cow::Owned(
                self.hardware_profiles
                    .iter()
                    .map(MemoryProfile::of)
                    .collect(),
            )
        } else {
            std::borrow::Cow::Borrowed(&self.memory_profiles)
        }
    }

    /// The gateway a new instance of this offering takes without a choice:
    /// for a home offering the shared gateway location chosen by default,
    /// or else the cheapest location with room for Dedicated IPv4, or
    /// else the cheapest gateway
    /// tier of an address of the rental's own (by their base charges, the
    /// first of equals); none for a cloud offering. The listed price and
    /// the traffic price a list shows are this gateway's. A shared IP,
    /// which has no address of its own, is never the default.
    #[must_use]
    pub fn default_gateway(&self) -> Option<DefaultGateway<'_>> {
        if self.host_mode != crate::hypervisor::HostMode::HomeGateway {
            return None;
        }
        self.gateway_locations
            .iter()
            .find(|place| place.preselected)
            .or_else(|| {
                self.gateway_locations
                    .iter()
                    .filter(|place| place.shared_bandwidth_room())
                    .min_by_key(|place| place.gateway_base_charge_microusd_per_month)
            })
            .map(DefaultGateway::Location)
            .or_else(|| {
                self.network_prices
                    .iter()
                    .filter(|price| price.gateway_tier != Some(GatewayTier::SharedIp))
                    .min_by_key(|price| price.gateway_base_charge_microusd_per_month)
                    .map(DefaultGateway::Tier)
            })
    }

    /// The monthly base price of the gateway a new instance of this
    /// offering takes without a choice ([`Self::default_gateway`]);
    /// nothing for a cloud offering.
    #[must_use]
    pub fn default_gateway_base_microusd_per_month(&self) -> u64 {
        match self.default_gateway() {
            Some(DefaultGateway::Location(place)) => place.gateway_base_charge_microusd_per_month,
            Some(DefaultGateway::Tier(price)) => price.gateway_base_charge_microusd_per_month,
            None => 0,
        }
    }

    /// The monthly price the catalog lists and orders by: the base price
    /// with the default gateway's ([`Self::default_gateway_base_microusd_per_month`])
    /// or the address's.
    #[must_use]
    pub fn listed_price_microusd_per_month(&self) -> u64 {
        self.base_price_microusd_per_month
            .saturating_add(self.default_gateway_base_microusd_per_month())
            .saturating_add(self.address_microusd_per_month)
    }

    /// The monthly price with the address `choice` names, or none when the
    /// offering has no such address. Dedicated: the base price with a
    /// home offering's default gateway's base price, or a cloud
    /// offering's own address's; shared: with the shared IP's; any: the
    /// listed price ([`Self::listed_price_microusd_per_month`]), which an
    /// offering always has; shared reference: with the platform's shared
    /// IP price ([`IpChoice::SharedReference`]), which every offering
    /// has. Unknown has none.
    #[must_use]
    pub fn price_for(&self, choice: IpChoice) -> Option<u64> {
        self.address_for(choice)
            .map(|address| self.base_price_microusd_per_month.saturating_add(address))
    }

    /// [`Self::price_for`] at full CPU.
    #[must_use]
    pub fn full_price_for(&self, choice: IpChoice) -> Option<u64> {
        self.address_for(choice).map(|address| {
            self.full_utilization_price_microusd_per_month
                .saturating_add(address)
        })
    }

    /// The traffic price per TB with the address `choice` names, as
    /// [`Self::default_traffic_microusd_per_tib`] for the dedicated one
    /// (and for any); the shared IP's is its own entry's, and the shared
    /// reference's that entry's where the offering has one, else the
    /// dedicated one's.
    #[must_use]
    pub fn traffic_for(&self, choice: IpChoice) -> Option<u64> {
        match choice {
            IpChoice::Dedicated => {
                self.address_for(choice)?;
                self.default_traffic_microusd_per_tib()
            }
            IpChoice::Any => self.default_traffic_microusd_per_tib(),
            IpChoice::Shared => self
                .shared_ip_price()
                .map(|price| price.combined_microusd_per_tib),
            IpChoice::SharedReference => self
                .traffic_for(IpChoice::Shared)
                .or_else(|| self.default_traffic_microusd_per_tib()),
            IpChoice::Unknown => None,
        }
    }

    /// The bandwidth limit of an instance with the address `choice` names:
    /// the shared IP's entry's for the shared one (and for the shared
    /// reference where the offering has one, else as for any); for the
    /// dedicated one (and for any) a cloud offering's own address's, and a
    /// home offering's default gateway's ([`Self::default_gateway`]; a
    /// shared gateway location is the Dedicated IPv4 tier's). `None` from
    /// older backends, which send none.
    #[must_use]
    pub fn bandwidth_for(&self, choice: IpChoice) -> Option<BandwidthView> {
        match choice {
            IpChoice::Shared => self.shared_ip_price()?.bandwidth,
            IpChoice::SharedReference => self
                .bandwidth_for(IpChoice::Shared)
                .or_else(|| self.bandwidth_for(IpChoice::Any)),
            IpChoice::Dedicated | IpChoice::Any => match self.host_mode {
                crate::hypervisor::HostMode::CloudRouted => {
                    self.network_prices
                        .iter()
                        .find(|price| price.gateway_tier.is_none())
                        .or_else(|| self.network_prices.first())?
                        .bandwidth
                }
                crate::hypervisor::HostMode::HomeGateway => match self.default_gateway()? {
                    DefaultGateway::Location(_) => {
                        self.network_prices
                            .iter()
                            .find(|price| price.gateway_tier == Some(GatewayTier::SharedBandwidth))?
                            .bandwidth
                    }
                    DefaultGateway::Tier(price) => price.bandwidth,
                },
                crate::hypervisor::HostMode::Unknown => None,
            },
            IpChoice::Unknown => None,
        }
    }

    fn shared_ip_price(&self) -> Option<&NetworkPriceView> {
        self.network_prices
            .iter()
            .find(|price| price.gateway_tier == Some(GatewayTier::SharedIp))
    }

    /// The monthly charge of the address `choice` names, beside the base
    /// price.
    fn address_for(&self, choice: IpChoice) -> Option<u64> {
        match choice {
            IpChoice::Dedicated => match self.host_mode {
                crate::hypervisor::HostMode::HomeGateway => self
                    .default_gateway()
                    .map(|_| self.default_gateway_base_microusd_per_month()),
                crate::hypervisor::HostMode::CloudRouted => self
                    .network_prices
                    .iter()
                    .any(|price| price.gateway_tier.is_none())
                    .then_some(self.address_microusd_per_month),
                crate::hypervisor::HostMode::Unknown => None,
            },
            IpChoice::Shared => self
                .shared_ip_price()
                .map(|price| price.gateway_base_charge_microusd_per_month),
            IpChoice::Any => Some(
                self.default_gateway_base_microusd_per_month()
                    .saturating_add(self.address_microusd_per_month),
            ),
            // The platform's shared IP price; from an older backend, which
            // sends none, the shared IP's entry, else the listed price.
            IpChoice::SharedReference => self
                .shared_ip_reference_microusd_per_month
                .or_else(|| self.address_for(IpChoice::Shared))
                .or_else(|| self.address_for(IpChoice::Any)),
            IpChoice::Unknown => None,
        }
    }

    /// The price at full CPU with the default gateway's base price or the
    /// address's.
    #[must_use]
    pub fn listed_full_price_microusd_per_month(&self) -> u64 {
        self.full_utilization_price_microusd_per_month
            .saturating_add(self.default_gateway_base_microusd_per_month())
            .saturating_add(self.address_microusd_per_month)
    }

    /// The provider's own traffic rate per TB of a home offering, which a
    /// shared gateway location's rate is added to: the Dedicated IPv4
    /// tier's combined rate less the rate of the location it was priced
    /// at (the preselected one, else the first with room for shared
    /// bandwidth); 0 without either.
    #[must_use]
    pub fn provider_traffic_microusd_per_tib(&self) -> u64 {
        let shared = self
            .network_prices
            .iter()
            .find(|price| price.gateway_tier == Some(GatewayTier::SharedBandwidth));
        let priced = self
            .gateway_locations
            .iter()
            .find(|place| place.preselected)
            .or_else(|| {
                self.gateway_locations
                    .iter()
                    .find(|place| place.shared_bandwidth_room())
            });
        match (shared, priced) {
            (Some(shared), Some(place)) => shared
                .combined_microusd_per_tib
                .saturating_sub(place.gateway_network_microusd_per_tib),
            _ => 0,
        }
    }

    /// Where a shared IP of a home offering is placed without a choice: the
    /// closest location with a free slice whose path crosses no bottleneck.
    /// None where the tier is not sold, or no listed location is such a one
    /// (the backend places it then, at the tier's price).
    #[must_use]
    pub fn shared_ip_default_location(&self) -> Option<&GatewayLocationView> {
        self.shared_ip_price()?;
        self.gateway_locations
            .iter()
            .find(|place| !place.shared_ip_full && !place.bottleneck)
    }

    /// The host's own traffic rate per TB under a shared IP, which a
    /// gateway's rate is added to: the shared IP's combined rate less the
    /// gateway's rate at [`Self::shared_ip_default_location`]. None without
    /// such a location or its prices, or where the two do not fit together.
    #[must_use]
    pub fn shared_ip_provider_traffic_microusd_per_tib(&self) -> Option<u64> {
        let place = self.shared_ip_default_location().filter(|place| {
            place.has_shared_ip_prices()
                || place.gateway_options.iter().any(|option| {
                    option.tier == GatewayTier::SharedIp
                        && option.room
                        && option.base_microusd_per_month
                            == place.shared_ip_base_charge_microusd_per_month
                        && option.traffic_microusd_per_tib
                            == place.shared_ip_network_microusd_per_tib
                })
        })?;
        self.shared_ip_price()?
            .combined_microusd_per_tib
            .checked_sub(place.shared_ip_network_microusd_per_tib)
    }

    /// The shared IP prices with room at [`Self::shared_ip_default_location`]
    /// besides the one taken there without a choice, in the location's order.
    /// None where the offering's shared IP price is not that location's, so
    /// that the host's own rate is not known.
    pub fn shared_ip_options(&self) -> impl Iterator<Item = SharedIpOption<'_>> {
        let place = self.shared_ip_default_location().filter(|place| {
            self.shared_ip_price().is_some_and(|price| {
                price.gateway_base_charge_microusd_per_month
                    == place.shared_ip_base_charge_microusd_per_month
            })
        });
        place
            .zip(self.shared_ip_provider_traffic_microusd_per_tib())
            .into_iter()
            .flat_map(move |(place, provider)| {
                place
                    .gateway_options
                    .iter()
                    .filter(|option| {
                        option.tier == GatewayTier::SharedIp
                            && option.room
                            && (
                                option.base_microusd_per_month,
                                option.traffic_microusd_per_tib,
                            ) != (
                                place.shared_ip_base_charge_microusd_per_month,
                                place.shared_ip_network_microusd_per_tib,
                            )
                    })
                    .filter_map(move |option| {
                        Some(SharedIpOption {
                            location: &place.location,
                            option,
                            full_price_microusd_per_month: self
                                .full_utilization_price_microusd_per_month
                                .checked_add(option.base_microusd_per_month)?,
                            combined_microusd_per_tib: provider
                                .checked_add(option.traffic_microusd_per_tib)?,
                        })
                    })
            })
    }

    /// The traffic price per TB a list shows: a cloud offering's own
    /// (its price without a gateway tier, else its first), a home
    /// offering's through the gateway it takes without a choice
    /// ([`Self::default_gateway`]), as its listed price does; none when it
    /// has no price. The website's Capacity and `ghost catalog offerings`
    /// both show it, with no "from".
    #[must_use]
    pub fn default_traffic_microusd_per_tib(&self) -> Option<u64> {
        match self.host_mode {
            crate::hypervisor::HostMode::CloudRouted => self
                .network_prices
                .iter()
                .find(|price| price.gateway_tier.is_none())
                .or_else(|| self.network_prices.first())
                .map(|price| price.combined_microusd_per_tib),
            crate::hypervisor::HostMode::HomeGateway => match self.default_gateway()? {
                DefaultGateway::Location(place) => Some(
                    self.provider_traffic_microusd_per_tib()
                        .saturating_add(place.gateway_network_microusd_per_tib),
                ),
                DefaultGateway::Tier(price) => Some(price.combined_microusd_per_tib),
            },
            crate::hypervisor::HostMode::Unknown => None,
        }
    }
}

/// A shared IP price of a home offering that is taken only when chosen
/// ([`OfferingView::shared_ip_options`]).
#[derive(Clone, Copy, Debug)]
pub struct SharedIpOption<'a> {
    /// The location's code, which a request names beside the option.
    pub location: &'a str,
    pub option: &'a GatewayPriceOption,
    /// The offering's monthly price at full CPU with the option's base.
    pub full_price_microusd_per_month: u64,
    /// The option's traffic rate per TB with the host's own.
    pub combined_microusd_per_tib: u64,
}

/// The gateway a new instance of a home offering takes without a choice
/// ([`OfferingView::default_gateway`]): a shared gateway location, or a
/// gateway tier where the offering lists no location.
#[derive(Clone, Copy, Debug)]
pub enum DefaultGateway<'a> {
    Location(&'a GatewayLocationView),
    Tier(&'a NetworkPriceView),
}

/// Whether every host of an offering, with nothing else in its pools, has
/// room for a backup of the offering's root: in a backup pool for the
/// artifact of a local backup, and in the root pool, beside the instance's
/// disk, for the copy-on-write space a backup of the running instance
/// needs. A stopped instance's hosted backup needs no room.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfferingBackupLimitsView {
    pub local_running: bool,
    pub local_stopped: bool,
    pub hosted_running: bool,
}

/// One provider of `GET /v1/catalog/providers`: what its public offerings
/// in the catalog's snapshot hold now, and the total CPU score of its
/// listed hosts. A private host (item 81) never counts. Read by the
/// website alone; fields added later are optional.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderSummaryView {
    pub provider_id: Uuid,
    pub provider_name: String,
    /// Its owner's account alias, such as `gh-abcdefgh`.
    #[serde(default)]
    pub provider_alias: String,
    /// The provider's approved HTTPS website.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_website_url: Option<String>,
    /// The distinct hosts of its public offerings.
    pub host_count: u32,
    pub offering_count: u32,
    /// The locations of its offerings, by code.
    #[serde(default)]
    pub locations: Vec<ProviderLocationView>,
    /// The host types of its offerings, each once, cloud first.
    #[serde(default)]
    pub host_modes: Vec<HostMode>,
    /// The CPU models of its offerings, each once, as the offerings name
    /// them.
    #[serde(default)]
    pub cpu_models: Vec<String>,
    /// The logical threads of its listed hosts together.
    pub logical_threads: u64,
    /// The guest memory its listed hosts offer for rent together, their
    /// rentals not taken off.
    #[serde(default)]
    pub offered_memory_bytes: u64,
    /// The root disk its listed hosts offer for rent together, their
    /// rentals not taken off.
    #[serde(default)]
    pub offered_disk_bytes: u64,
    /// The sum over its listed hosts of each whole host's total figure,
    /// scaled from its best single-thread score using the physical cores and
    /// SMT threads across the whole host. The sum uses the newest suite's
    /// scale. A host without a score from that suite adds 0.
    pub total_cpu_score: u64,
    /// The best single-thread score among its listed hosts on the newest
    /// suite; none while no host has one.
    #[serde(default)]
    pub best_single_thread_mark: Option<u32>,
    /// Its cheapest offering's monthly price with the platform's shared
    /// IP price ([`IpChoice::SharedReference`]).
    pub cheapest_price_microusd_per_month: u64,
    /// The provider's spend-weighted rating, as its offerings carry it.
    #[serde(default)]
    pub rating_millistars: Option<u32>,
    #[serde(default)]
    pub review_count: u32,
    /// What the provider holds as a security deposit, less what it is
    /// withdrawing; absent when none and from older backends (item 243).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_security_deposit_microusd: Option<u64>,
}

/// A location of a provider's offerings ([`ProviderSummaryView`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderLocationView {
    pub location: String,
    pub location_name: String,
    pub country_code: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WriteProviderReviewRequest {
    pub expected_revision: u64,
    pub rating: u32,
    pub body: String,
}

/// A CPU score of the platform's single-thread suite: a host's best score of its last seven daily
/// runs, on a scale where the reference machine scores 1696. Runs of two hosts are never pooled.
/// The four fields before `suite` are required and always filled, because installed clients decode
/// them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CpuBenchmarkView {
    /// A host's best score of its last seven daily runs. For an offering:
    /// the average of its measured hosts' best scores, rounded.
    pub single_thread_mark: u32,
    /// Approximate total figure for the size: the single-thread score
    /// scaled by its vCPU count and by the cores and SMT threads of a
    /// fitting NUMA node. On a view with no size (a provider's host page)
    /// it is the single-thread score.
    pub estimated_instance_mark: u64,
    /// The page that says how the score is measured.
    pub source_url: String,
    /// When the best run started (the newest of them, for an offering).
    pub measured_at: DateTime<Utc>,
    /// The suite that produced the score (`gh-st-3`); absent from older
    /// backends.
    #[serde(default)]
    pub suite: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NetworkPriceView {
    pub gateway_tier: Option<GatewayTier>,
    pub gateway_base_charge_microusd_per_month: u64,
    /// Per TB (10^12 bytes); the `_per_tib` name predates item 461.
    pub combined_microusd_per_tib: u64,
    /// The bandwidth limit of an instance of the offering's size with this
    /// choice. Absent from older backends.
    #[serde(default)]
    pub bandwidth: Option<BandwidthView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cloud_bandwidth_options: Vec<CloudBandwidthOffer>,
    /// Guest IPv6 prefix lengths for this cloud address choice, sorted and
    /// unique. Empty when IPv6 is unavailable on any host offering this choice.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_prefix_lengths: Vec<u8>,
    /// What a rental or a gateway change onto this choice pays once, from
    /// the funded balance, beside the creation charge: the gateway setup
    /// fee of a Dedicated IPv4 or Dedicated gateway lease or of a cloud
    /// offering's Dedicated IP (its own address), 0 for the others and
    /// while it is off. Absent (0) from older backends.
    #[serde(default)]
    pub setup_fee_microusd: u64,
}

/// A cloud bandwidth purchase as quoted by the platform.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CloudBandwidthQuote {
    pub factor: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_mbit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_microusd_per_month: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct CloudBandwidthOffer {
    pub factor: u8,
    pub limit_mbit: u32,
    pub extra_microusd_per_month: u64,
    pub extra_reservation_microusd: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct CloudBandwidthView {
    pub factor: u8,
    pub limit_mbit: Option<u32>,
    /// The advertised rate with no paid tier, before any renter limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub included_limit_mbit: Option<u32>,
    pub extra_microusd_per_month: u64,
    pub host_limited: bool,
    pub pending_factor: Option<u8>,
    #[serde(default)]
    pub can_remove: bool,
    pub options: Vec<CloudBandwidthOffer>,
}

/// An instance's bandwidth limit, each direction.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BandwidthView {
    /// In Mbit/s; `None` when it is not limited.
    pub limit_mbit: Option<u32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeGatewayBandwidthRequest {
    pub bandwidth_mbit: Option<u32>,
    pub total_base_microusd_per_month: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayBandwidthChoiceView {
    pub bandwidth_mbit: Option<u32>,
    pub limit_mbit: u32,
    pub total_base_microusd_per_month: u64,
    pub room: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayBandwidthView {
    pub purchased_bandwidth_mbit: Option<u32>,
    pub options: Vec<GatewayBandwidthChoiceView>,
}

/// A paid bandwidth choice and its quoted total monthly base charge.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayBandwidthSelection {
    pub bandwidth_mbit: u32,
    pub total_base_microusd_per_month: u64,
}

/// The priced gateway option confirmed by a renter for the chosen tier and location.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayOfferSelection {
    pub base_microusd_per_month: u64,
    pub traffic_microusd_per_tib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<GatewayBandwidthSelection>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayBandwidthOffer {
    #[serde(flatten)]
    pub selection: GatewayBandwidthSelection,
    pub room: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayPriceOption {
    pub tier: GatewayTier,
    pub base_microusd_per_month: u64,
    pub traffic_microusd_per_tib: u64,
    pub room: bool,
    pub base_bandwidth_mbit: u32,
    #[serde(default)]
    pub bandwidth_options: Vec<GatewayBandwidthOffer>,
    /// Whether an instance placed at this price gets a public IPv6 beside
    /// its IPv4. Absent (false) from older backends.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv6: bool,
    /// Guest IPv6 prefix lengths at this price, sorted and unique.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_prefix_lengths: Vec<u8>,
}

/// Gateway choices and network prices projected for one home instance size.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct GatewayOptionsView {
    pub gateway_locations: Vec<GatewayLocationView>,
    pub network_prices: Vec<NetworkPriceView>,
    pub full_gateway_tiers: Vec<GatewayTier>,
    /// The creation charge for an instance gateway change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_creation_charge_microusd: Option<u64>,
}

/// A location a Dedicated IPv4 or shared IP instance of a home offering
/// may be reached through: a shared gateway there has room for either
/// tier. `shared_bandwidth_offered` says whether Dedicated IPv4 is sold
/// there at all, and each tier's `_full` that it has no room now.
#[allow(clippy::struct_excessive_bools)] // A wire format of flags.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct GatewayLocationView {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateway_options: Vec<GatewayPriceOption>,
    pub location: String,
    pub location_name: String,
    pub country_code: String,
    /// The great-circle distance from the host, in kilometres.
    pub distance_km: u32,
    /// Traffic between the host and this location crosses a bottleneck, a
    /// congested or long-haul path; choose it knowingly.
    pub bottleneck: bool,
    /// Taken without a choice: the closest that crosses no bottleneck.
    pub preselected: bool,
    /// What a Dedicated IPv4 instance pays for the gateway placement
    /// takes there: a month's base charge, and the traffic rate on top of
    /// the offering's provider rate. A move there takes these prices.
    /// Absent from older backends.
    #[serde(default)]
    pub gateway_base_charge_microusd_per_month: u64,
    #[serde(default)]
    pub gateway_network_microusd_per_tib: u64,
    /// The same for a shared IP instance placed there: the base charge and traffic rate of the
    /// gateway a slice would be taken on. Absent from older backends (0, and not full: show the
    /// offering's shared IP price).
    #[serde(default)]
    pub shared_ip_base_charge_microusd_per_month: u64,
    #[serde(default)]
    pub shared_ip_network_microusd_per_tib: u64,
    /// No gateway there has a free slice (or none takes slices): the
    /// shared IP tier cannot be placed at this location now. The tier
    /// itself is offered only where a location that crosses no bottleneck
    /// has a free slice.
    #[serde(default)]
    pub shared_ip_full: bool,
    /// Whether a gateway there sells Dedicated IPv4 at all; false where
    /// its gateways have no address for it and sell shared IP only. Older
    /// backends list only locations that sell it.
    #[serde(default = "shared_bandwidth_offered_default")]
    pub shared_bandwidth_offered: bool,
    /// Dedicated IPv4 is sold there, but no gateway there has room for
    /// it now. Never set where it is not offered.
    #[serde(default)]
    pub shared_bandwidth_full: bool,
}

const fn shared_bandwidth_offered_default() -> bool {
    true
}

impl GatewayLocationView {
    /// Whether the location says what a shared IP costs there: an older
    /// backend sends none (0, and not full).
    #[must_use]
    pub fn has_shared_ip_prices(&self) -> bool {
        self.gateway_options
            .iter()
            .any(|option| option.tier == GatewayTier::SharedIp)
            || self.shared_ip_base_charge_microusd_per_month > 0
            || self.shared_ip_network_microusd_per_tib > 0
            || self.shared_ip_full
    }

    /// Dedicated IPv4 can be placed here now: offered and not full.
    #[must_use]
    pub const fn shared_bandwidth_room(&self) -> bool {
        self.shared_bandwidth_offered && !self.shared_bandwidth_full
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInstanceRequest {
    pub offering_id: String,
    /// What a VM's root disk holds at first: an image or a backup. Exactly
    /// one of `source`, `container` and `template` is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<InstanceSource>,
    /// A container instance's image and how it runs: given instead of `source`, on an offering that
    /// lists `container` in its kinds. It takes no SSH keys, cloud-init or startup command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<CreateContainerRequest>,
    /// A catalog template slug, given instead of `source` or `container`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Required for home-hosted instances. For a cloud-routed instance,
    /// absent for an address of its own, or `shared_ip` to share its host's
    /// address (a slice of its ports) where the offering lists that tier.
    #[serde(default, deserialize_with = "known_option")]
    pub gateway_tier: Option<GatewayTier>,
    /// For a Dedicated IPv4 or shared IP instance, the location of the
    /// shared gateway it is reached through, from the offering's
    /// `gateway_locations`; the preselected one without.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_location: Option<String>,
    pub ssh_public_keys: Vec<String>,
    pub cloud_init: Option<String>,
    /// RFC 1123 hostname. The backend generates one when omitted.
    pub hostname: Option<String>,
    /// The instance's name ([`InstanceView::name`]), by the rules of a
    /// hostname; the hostname when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// One-time shell program run by cloud-init on the guest's first boot.
    pub startup_command: Option<String>,
    /// Which of the account's saved SSH keys ([`AccountSshKeyView`]) are
    /// installed beside `ssh_public_keys`: absent, every saved key (the
    /// CLI's default; none for a backup source, whose system keeps its
    /// keys); given, those keys, which must be the account's, possibly
    /// none. The keys are copied into the instance when it is made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_ids: Option<Vec<Uuid>>,
    /// The new instance's tags ([`InstanceView::tags`], [`valid_tag`], at
    /// most [`MAXIMUM_INSTANCE_TAGS`], duplicates folded). Absent, an
    /// image's or a container's instance starts with none and a backup's
    /// with the tags its instance carries now; given, these, an empty list
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Place the instance on a host of this LAN mesh ([`LanMeshView`])
    /// alone; refused when no host of the offering in it can take the
    /// instance now. Absent, any host of the offering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_mesh_id: Option<Uuid>,
    /// The operator's (`ghost admin instance create --host`, item 261), and
    /// a platform app's for its own account's rentals (item 323g1): place
    /// the instance on this host of the offering, which must take rentals
    /// now; refused (403) for anyone else. `ghost` never sends it, and a
    /// backend before it refuses the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<Uuid>,
    /// The part of the disk kept for the instance's snapshots, in percent,
    /// 0 to [`MAXIMUM_SNAPSHOT_RESERVE_PERCENT`] (item 298 of the
    /// platform): the guest sees the rest. 0 keeps none, and the instance
    /// takes no snapshots. Absent, the platform's default rule, lowered so
    /// that the image, backup or clone fits; a percentage that does not
    /// fit is refused (422 `snapshot_reserve_too_large`). A host that takes
    /// no snapshots keeps none. A backend before it refuses the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_percent: Option<u8>,
    /// Fixed snapshot reserve in bytes, in whole MiB, up to half the disk.
    /// Zero keeps none. Cannot be combined with a percentage. The reserve
    /// must leave room for the image, backup or clone (422 if it does not).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_option: Option<GatewayOfferSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_bandwidth: Option<CloudBandwidthQuote>,
    /// The root disk: the offering's standard `root_disk_bytes`, or a size
    /// in steps of 1 MiB on files or 4 MiB on thin LVM, from half standard to
    /// [`crate::root_disk::MAX_ROOT_DISK_MULTIPLE`] times it. Absent, the
    /// standard one. A backend before it refuses the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_bytes: Option<u64>,
    /// Start with the firewall enabled ([`InstanceView::firewall`]): every
    /// public port but the one to SSH is closed from the first forward
    /// written. Shared IP alone. Sent only when true, since a backend
    /// before it refuses the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall: bool,
}

/// The largest snapshot reserve a renter may ask for, in percent of the
/// disk ([`CreateInstanceRequest::snapshot_reserve_percent`]).
pub const MAXIMUM_SNAPSHOT_RESERVE_PERCENT: u8 = 50;

/// The initial contents for a newly rented instance. Backup restoration is a
/// creation source, not an in-place mutation of the backup's original VM.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InstanceSource {
    Image {
        image_id: Uuid,
    },
    Backup {
        backup_id: Uuid,
        /// Restore pricing is immutable on the backup, but the user still
        /// authorizes the byte-metered charge for this particular request
        /// with the charge it accepted; an older `ghost` sends the billing
        /// key's signature instead.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        billing_authorization: Option<BillingAuthorization>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accepted_charge: Option<AcceptedCharge>,
        /// The caller can authorize a local restore with its recovery key.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        supports_key_rewrap: bool,
    },
    /// A clone of the account's instance `instance_id` on its own host
    /// (item 317a) or on another host of its LAN mesh (item 295a): the new
    /// instance's root disk is a copy of the instance's, of a running one
    /// as a backup reads it. The offering is of one of those hosts
    /// ([`MeshHostsView`]), with a root disk at least the instance's. A
    /// backend before it refuses the kind.
    Instance {
        instance_id: Uuid,
        /// Which host the clone goes to. Absent, the instance's own host
        /// when the offering is on it and it has room, else another host
        /// of its LAN mesh. A backend before item 317a refuses the field,
        /// so it is sent only when chosen.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<CloneHost>,
    },
}

/// Which host a clone goes to ([`InstanceSource::Instance`], item 317a),
/// or a move ([`MoveInstanceRequest::host`], item 317b).
/// A request's choice: a value this backend does not know is refused.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneHost {
    /// The instance's own host, its disk copied on the host.
    Same,
    /// Another host of its host's LAN mesh, never its own.
    Other,
}

/// The most environment variables a container instance is given.
pub const MAXIMUM_CONTAINER_ENV_VARS: usize = 64;

/// The longest name of a container's environment variable.
pub const MAXIMUM_CONTAINER_ENV_NAME_BYTES: usize = 256;

/// The longest value of a container's environment variable.
pub const MAXIMUM_CONTAINER_ENV_VALUE_BYTES: usize = 32 << 10;

/// The most a container's environment takes, names and values together.
pub const MAXIMUM_CONTAINER_ENV_BYTES: usize = 64 << 10;

/// The most arguments of a container's entrypoint, and of its command.
pub const MAXIMUM_CONTAINER_ARGUMENTS: usize = 256;

/// The most an entrypoint's or a command's arguments take together.
pub const MAXIMUM_CONTAINER_ARGUMENT_BYTES: usize = 64 << 10;

/// The longest user and working directory of a container.
pub const MAXIMUM_CONTAINER_USER_BYTES: usize = 256;

/// The longest a stop waits for a container's process, in seconds.
pub const MAXIMUM_CONTAINER_STOP_TIMEOUT_SECONDS: u32 = 300;

/// The most paths of the renter's a container instance keeps across a
/// redeploy ([`CreateContainerRequest::volumes`]); the host adds the
/// images' own `VOLUME` paths, up to 64 in all.
pub const MAXIMUM_CONTAINER_VOLUMES: usize = 32;

/// The longest path a container instance keeps across a redeploy.
pub const MAXIMUM_CONTAINER_VOLUME_BYTES: usize = 4095;

/// The renter's paths a redeploy keeps, as the API takes them: each
/// absolute and normalised (no `.` or `..` component, no empty one, no
/// trailing slash), not `/` itself, of at most
/// [`MAXIMUM_CONTAINER_VOLUME_BYTES`] and without NUL, each once, at most
/// [`MAXIMUM_CONTAINER_VOLUMES`].
///
/// # Errors
///
/// Why the paths are refused, in the API's words.
pub fn validate_container_volumes(volumes: &[String]) -> Result<(), String> {
    if volumes.len() > MAXIMUM_CONTAINER_VOLUMES {
        return Err(format!(
            "container.volumes holds at most {MAXIMUM_CONTAINER_VOLUMES} paths"
        ));
    }
    for (index, path) in volumes.iter().enumerate() {
        let normalised = path.len() > 1
            && path.len() <= MAXIMUM_CONTAINER_VOLUME_BYTES
            && !path.contains('\0')
            && path.strip_prefix('/').is_some_and(|rest| {
                rest.split('/')
                    .all(|component| !matches!(component, "" | "." | ".."))
            });
        if !normalised {
            return Err(format!(
                "container.volumes path {index} must be an absolute, normalised path other than /, without . or .. components, empty components or a trailing slash, of at most {MAXIMUM_CONTAINER_VOLUME_BYTES} bytes"
            ));
        }
        if volumes[..index].contains(path) {
            return Err(format!("container.volumes names the path {index} twice"));
        }
    }
    Ok(())
}

/// A container instance's image and the renter's overrides of its config, as `docker run` takes
/// them.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateContainerRequest {
    /// `[REGISTRY/]REPOSITORY[:TAG]` or `[REGISTRY/]REPOSITORY@sha256:HEX`
    /// ([`crate::container_image::ImageReference`]); a tag is resolved to
    /// its digest when the instance is created, and the instance keeps
    /// that digest. Exactly one of it and `stock_image` is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// One of the platform's stock images by its slug (`GET /v1/catalog/container-images`), such as
    /// `debian-13`: it runs the distribution's own init system, so it takes no `entrypoint`,
    /// `command`, `user` or `workdir`, and needs SSH keys as a VM does (the request's
    /// `ssh_public_keys` and `ssh_key_ids`). Its restart policy is `on_failure` when none is named,
    /// its stop timeout 60 seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stock_image: Option<String>,
    /// Replaces the image's entrypoint, and clears its command unless
    /// `command` is given too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
    /// Replaces the image's command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Each replaces the image's variable of its name, or is added. Kept
    /// encrypted, and never shown again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<ContainerEnvVar>,
    /// Docker's `user[:group]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// An absolute path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// How long a stop waits for the process after its stop signal, 0 to
    /// 300 seconds; 10 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_timeout_seconds: Option<u32>,
    /// What happens when the process exits by itself; `always` when
    /// absent.
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub restart_policy: Option<RestartPolicy>,
    /// The renter's paths a redeploy keeps, beside the `VOLUME` paths of
    /// the image the instance runs and of the one it moves to
    /// ([`validate_container_volumes`]); none when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<String>,
}

/// One environment variable of a container instance's process. Its value
/// is a secret: [`std::fmt::Debug`] does not show it.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerEnvVar {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for ContainerEnvVar {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ContainerEnvVar")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The longest slug of a stock image.
pub const MAXIMUM_STOCK_IMAGE_SLUG_BYTES: usize = 64;

/// Whether `slug` is a stock image's slug: 1 to
/// [`MAXIMUM_STOCK_IMAGE_SLUG_BYTES`] lowercase letters, digits, `.` and
/// `-`, starting with a letter or digit.
#[must_use]
pub fn is_stock_image_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= MAXIMUM_STOCK_IMAGE_SLUG_BYTES
        && slug
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && slug.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
}

/// The longest operating-system family code ([`is_os_family`]).
pub const MAXIMUM_OS_FAMILY_BYTES: usize = 32;

/// Whether `code` is an operating-system family's code, as an image's
/// `os_family` names it (`debian`, `rocky`): 1 to
/// [`MAXIMUM_OS_FAMILY_BYTES`] lowercase letters, digits and `-`,
/// starting with a letter.
#[must_use]
pub fn is_os_family(code: &str) -> bool {
    code.len() <= MAXIMUM_OS_FAMILY_BYTES
        && code
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase())
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// What a container instance's request runs: an image of the renter's, or
/// one of the platform's stock images by its slug.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContainerImageChoice {
    Image(crate::container_image::ImageReference),
    Stock(String),
}

impl CreateContainerRequest {
    /// The request's own checks, as the API refuses it: one image, a
    /// reference or a stock image's slug, and every bound; a stock image
    /// takes none of the overrides that would replace its init.
    ///
    /// # Errors
    ///
    /// Why the request is refused, in the API's words.
    pub fn validate(&self) -> Result<ContainerImageChoice, String> {
        let image = match (&self.image, &self.stock_image) {
            (Some(image), None) => ContainerImageChoice::Image(
                image
                    .parse::<crate::container_image::ImageReference>()
                    .map_err(|error| format!("container.image is invalid: {error}"))?,
            ),
            (None, Some(slug)) => {
                if !is_stock_image_slug(slug) {
                    return Err(format!(
                        "container.stock_image must be a stock image's slug, such as debian-13, of at most {MAXIMUM_STOCK_IMAGE_SLUG_BYTES} bytes"
                    ));
                }
                if self.entrypoint.is_some()
                    || self.command.is_some()
                    || self.user.is_some()
                    || self.workdir.is_some()
                {
                    return Err(
                        "container.stock_image runs the image's own init system: it takes no entrypoint, command, user or workdir"
                            .to_owned(),
                    );
                }
                ContainerImageChoice::Stock(slug.clone())
            }
            (None, None) => {
                return Err(
                    "container needs image, a reference, or stock_image, a stock image's slug"
                        .to_owned(),
                );
            }
            (Some(_), Some(_)) => {
                return Err("container takes image or stock_image, not both".to_owned());
            }
        };
        if self.env.len() > MAXIMUM_CONTAINER_ENV_VARS {
            return Err(format!(
                "container.env holds at most {MAXIMUM_CONTAINER_ENV_VARS} variables"
            ));
        }
        let mut names = std::collections::HashSet::new();
        let mut env_bytes = 0_usize;
        for variable in &self.env {
            let name = variable.name.as_bytes();
            if name.is_empty()
                || name.len() > MAXIMUM_CONTAINER_ENV_NAME_BYTES
                || !(name[0].is_ascii_alphabetic() || name[0] == b'_')
                || !name
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            {
                return Err(format!(
                    "container.env names must be letters, digits and _, not starting with a digit, of at most {MAXIMUM_CONTAINER_ENV_NAME_BYTES} bytes"
                ));
            }
            if !names.insert(variable.name.as_str()) {
                return Err(format!(
                    "container.env names the variable {} twice",
                    variable.name
                ));
            }
            if variable.value.len() > MAXIMUM_CONTAINER_ENV_VALUE_BYTES
                || variable.value.contains('\0')
            {
                return Err(format!(
                    "container.env values have at most {MAXIMUM_CONTAINER_ENV_VALUE_BYTES} bytes and no NUL"
                ));
            }
            env_bytes = env_bytes
                .saturating_add(name.len())
                .saturating_add(variable.value.len());
        }
        if env_bytes > MAXIMUM_CONTAINER_ENV_BYTES {
            return Err(format!(
                "container.env takes at most {MAXIMUM_CONTAINER_ENV_BYTES} bytes, names and values together"
            ));
        }
        for (field, arguments) in [
            ("container.entrypoint", &self.entrypoint),
            ("container.command", &self.command),
        ] {
            let Some(arguments) = arguments else {
                continue;
            };
            let bytes = arguments.iter().fold(0_usize, |total, argument| {
                total.saturating_add(argument.len())
            });
            if arguments.len() > MAXIMUM_CONTAINER_ARGUMENTS
                || bytes > MAXIMUM_CONTAINER_ARGUMENT_BYTES
                || arguments.iter().any(|argument| argument.contains('\0'))
            {
                return Err(format!(
                    "{field} holds at most {MAXIMUM_CONTAINER_ARGUMENTS} arguments of {MAXIMUM_CONTAINER_ARGUMENT_BYTES} bytes together, and no NUL"
                ));
            }
        }
        if self.entrypoint.as_ref().is_some_and(Vec::is_empty)
            && self.command.as_ref().is_none_or(Vec::is_empty)
        {
            return Err(
                "container.entrypoint is empty and no command is given: the container would run nothing"
                    .to_owned(),
            );
        }
        if self.user.as_deref().is_some_and(|user| {
            user.is_empty()
                || user.len() > MAXIMUM_CONTAINER_USER_BYTES
                || user.contains(['\0', '\n', '\r', '/'])
        }) {
            return Err(format!(
                "container.user must be a user[:group] of 1 to {MAXIMUM_CONTAINER_USER_BYTES} bytes"
            ));
        }
        if self.workdir.as_deref().is_some_and(|workdir| {
            !workdir.starts_with('/')
                || workdir.len() > MAXIMUM_CONTAINER_USER_BYTES
                || workdir.contains('\0')
        }) {
            return Err(format!(
                "container.workdir must be an absolute path of at most {MAXIMUM_CONTAINER_USER_BYTES} bytes"
            ));
        }
        if self
            .stop_timeout_seconds
            .is_some_and(|seconds| seconds > MAXIMUM_CONTAINER_STOP_TIMEOUT_SECONDS)
        {
            return Err(format!(
                "container.stop_timeout_seconds is at most {MAXIMUM_CONTAINER_STOP_TIMEOUT_SECONDS}"
            ));
        }
        validate_container_volumes(&self.volumes)?;
        Ok(image)
    }
}

/// Refresh a custom container's saved image reference, optionally replacing
/// only its tag. Every setting, secret and allocation is preserved. A digest
/// stays pinned unless a tag is supplied. Stock images use the explicit
/// image and SSH key selection of [`RedeployInstanceRequest`] instead.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateInstanceRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

impl UpdateInstanceRequest {
    /// Check that a supplied value is a tag alone, using the image parser.
    ///
    /// # Errors
    /// Returns the tag's validation error.
    pub fn validate(&self) -> Result<(), String> {
        use crate::container_image::{ImagePin, ImageReference};
        if let Some(tag) = &self.tag {
            let parsed = format!("registry-1.docker.io/library/update:{tag}")
                .parse::<ImageReference>()
                .map_err(|_| "tag must be a tag alone: up to 128 letters, digits, _, . and -, not starting with . or -".to_owned())?;
            if parsed.pin != ImagePin::Tag(tag.clone()) {
                return Err("tag must be a tag alone, not an image reference or digest".to_owned());
            }
        }
        Ok(())
    }
}

/// Redeploy a container instance (`RedeployInstance`): it moves to another image, or another
/// version of its image, on its own root disk. Everything on the root but the kept paths is
/// replaced: the configured kept paths and the `VOLUME` paths of the image it runs and of the new one.
/// The host snapshots the root first and rolls back to it if the redeploy fails. Exactly one of
/// `image`, `stock_image` and `template`. A template specifies its own kept paths and settings.
/// For an image choice, each setting (`env` to `volumes`) keeps the
/// instance's current value when absent and replaces it when given (an empty list clears a list);
/// with `reset` an absent one takes a creation's default instead, and `clear` drops one of the
/// entrypoint, command, user and workdir alone for the new image's own. A stock image takes no
/// entrypoint, command, user or workdir: those of the current image are dropped when it moves to
/// one.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RedeployInstanceRequest {
    /// A catalog template slug, given instead of `image` or `stock_image`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Consent to replace any existing automatic deployment rule for this target.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replace_automation_rule: bool,
    /// As [`CreateContainerRequest::image`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// As [`CreateContainerRequest::stock_image`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stock_image: Option<String>,
    /// Replaces the environment; kept encrypted, and never shown again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<ContainerEnvVar>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_timeout_seconds: Option<u32>,
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub restart_policy: Option<RestartPolicy>,
    /// As [`CreateContainerRequest::volumes`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volumes: Option<Vec<String>>,
    /// For a stock image, as [`CreateInstanceRequest::ssh_public_keys`]:
    /// with the saved keys `ssh_key_ids` names, or every saved key of the
    /// account when it names none. A renter's image takes none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_public_keys: Vec<String>,
    /// As [`CreateInstanceRequest::ssh_key_ids`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_ids: Option<Vec<Uuid>>,
    /// Absent settings take a creation's defaults instead of the
    /// instance's current values.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reset: bool,
    /// The settings that take the new image's own instead of the current
    /// value; absent from older clients, which keep them. A setting named
    /// here and given is refused ([`Self::validate`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clear: Vec<RedeploySetting>,
    /// The image refresh run whose staged stock image `stock_image` names
    /// ([`StageContainerCandidatesRequest`]): only for the platform's
    /// `image_refresh` account (item 363); anyone else gets 403. A backend
    /// before it refuses the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_run_id: Option<Uuid>,
}

/// A container setting a redeploy can drop for the new image's own
/// ([`RedeployInstanceRequest::clear`]). The backend receives it and no
/// client decodes it, so it has no `Unknown`: a name it does not know is
/// refused.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum RedeploySetting {
    Entrypoint,
    Command,
    User,
    Workdir,
}

impl RedeploySetting {
    /// The setting's name in a request.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Entrypoint => "entrypoint",
            Self::Command => "command",
            Self::User => "user",
            Self::Workdir => "workdir",
        }
    }
}

impl RedeployInstanceRequest {
    /// Check template exclusivity and refuse a setting both given and cleared.
    ///
    /// # Errors
    ///
    /// The refusal's words, which name the setting.
    pub fn validate(&self) -> Result<(), String> {
        if self.template.is_some() {
            if self.image.is_some() || self.stock_image.is_some() || self.candidate_run_id.is_some()
            {
                return Err("a template is selected instead of an image".into());
            }
            if self.env.is_some()
                || self.entrypoint.is_some()
                || self.command.is_some()
                || self.user.is_some()
                || self.workdir.is_some()
                || self.stop_timeout_seconds.is_some()
                || self.restart_policy.is_some()
                || self.volumes.is_some()
                || self.reset
                || !self.clear.is_empty()
            {
                return Err("a template sets its own kept paths and container settings".into());
            }
        } else if self.replace_automation_rule {
            return Err("automatic deployment replacement confirmation requires a template".into());
        }
        for setting in &self.clear {
            let given = match setting {
                RedeploySetting::Entrypoint => self.entrypoint.is_some(),
                RedeploySetting::Command => self.command.is_some(),
                RedeploySetting::User => self.user.is_some(),
                RedeploySetting::Workdir => self.workdir.is_some(),
            };
            if given {
                return Err(format!(
                    "{} is both given and cleared; a redeploy takes one or the other",
                    setting.name()
                ));
            }
        }
        Ok(())
    }

    /// Whether the instance's `setting` goes on to the new image: not when
    /// it is cleared, the settings are reset or a stock image has none.
    fn keeps(&self, setting: RedeploySetting) -> bool {
        !self.reset && self.stock_image.is_none() && !self.clear.contains(&setting)
    }

    /// The container the instance runs after the redeploy, from what it
    /// runs now (`current`, its environment left out): the request's image
    /// and the settings it gives, the others `current`'s unless `reset`
    /// or, for the entrypoint, command, user and workdir, `clear`. A stock
    /// image keeps none of those. Its environment is the request's, empty when it gives
    /// none: the caller keeps the current one then.
    #[must_use]
    pub fn merged(&self, current: &CreateContainerRequest) -> CreateContainerRequest {
        let keep = !self.reset;
        CreateContainerRequest {
            image: self.image.clone(),
            stock_image: self.stock_image.clone(),
            entrypoint: self.entrypoint.clone().or_else(|| {
                current
                    .entrypoint
                    .clone()
                    .filter(|_| self.keeps(RedeploySetting::Entrypoint))
            }),
            command: self.command.clone().or_else(|| {
                current
                    .command
                    .clone()
                    .filter(|_| self.keeps(RedeploySetting::Command))
            }),
            env: self.env.clone().unwrap_or_default(),
            user: self.user.clone().or_else(|| {
                current
                    .user
                    .clone()
                    .filter(|_| self.keeps(RedeploySetting::User))
            }),
            workdir: self.workdir.clone().or_else(|| {
                current
                    .workdir
                    .clone()
                    .filter(|_| self.keeps(RedeploySetting::Workdir))
            }),
            stop_timeout_seconds: self
                .stop_timeout_seconds
                .or(current.stop_timeout_seconds.filter(|_| keep)),
            restart_policy: self
                .restart_policy
                .or(current.restart_policy.filter(|_| keep)),
            volumes: self.volumes.clone().unwrap_or_else(|| {
                if keep {
                    current.volumes.clone()
                } else {
                    Vec::new()
                }
            }),
        }
    }

    /// Whether the redeploy gives the instance a new environment: the one
    /// it names, or none with `reset`.
    #[must_use]
    pub fn replaces_env(&self) -> bool {
        self.env.is_some() || self.reset
    }
}

/// Gateway tiers use stable API values. The CLI also accepts the legacy
/// spellings as aliases for the current tier names.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum GatewayTier {
    /// A shared gateway in one of a few central regions, and a reserved
    /// public address of the rental's own.
    #[cfg_attr(feature = "clap", value(name = "dedicated-ipv4", aliases = ["dedicated_ipv4", "shared_bandwidth", "shared-bandwidth"]))]
    SharedBandwidth,
    /// A gateway of the rental's own in the region nearest to its home
    /// host, whose address is the rental's.
    #[cfg_attr(feature = "clap", value(name = "dedicated-gateway", aliases = ["dedicated_gateway", "high_bandwidth", "high-bandwidth"]))]
    HighBandwidth,
    /// A slice of a shared gateway's own address: a range of its ports
    /// forwarded to the rental, each to a port the renter chooses, and a
    /// range its outgoing connections leave from. Older releases read it
    /// as [`Self::Unknown`].
    #[cfg_attr(feature = "clap", value(name = "shared-ip", alias = "shared_ip"))]
    SharedIp,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

/// The most SSH public keys one instance request may carry.
pub const MAX_SSH_PUBLIC_KEYS: usize = 20;

/// The largest JSON body of a request that sets up a system (creating an
/// instance, a reinstall), as sent: cloud-init user data of the most it
/// may hold (1 MiB) grows when JSON escapes its line breaks, tabs, quotes
/// and backslashes, so a client checks the body it sends against this.
pub const MAX_INITIALIZATION_BODY_BYTES: usize = 1_200_000;

/// The longest SSH public key line an instance request may carry.
pub const MAX_SSH_PUBLIC_KEY_BYTES: usize = 16_384;

/// The OpenSSH public key types every guest's `authorized_keys` takes.
pub const SSH_PUBLIC_KEY_TYPES: [&str; 7] = [
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// The OpenSSH public key types only some images' sshd takes (item 506):
/// a guest gets a key of one only where its image lists the type
/// ([`ImageView::extra_ssh_key_types`]), as an sshd that does not know a
/// type skips its line without a word.
pub const IMAGE_SSH_PUBLIC_KEY_TYPES: [&str; 1] = [SSH_MLDSA44_ED25519];

const SSH_MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";

/// The key of an `ssh-mldsa44-ed25519` blob: the ML-DSA-44 key (1312
/// bytes) and the Ed25519 key (32) in one SSH string.
const SSH_MLDSA44_ED25519_KEY_BYTES: usize = 1312 + 32;

/// Whether `value` is one OpenSSH public key line without options:
/// a type from [`SSH_PUBLIC_KEY_TYPES`], the standard-base64 key blob
/// starting with that type, and an optional comment.
#[must_use]
pub fn valid_ssh_public_key(value: &str) -> bool {
    ssh_public_key_parts(value)
        .is_some_and(|(algorithm, _)| SSH_PUBLIC_KEY_TYPES.contains(&algorithm))
}

/// Whether `value` is a public key line as [`valid_ssh_public_key`] takes
/// it, of a type every guest takes or of one only some images take
/// ([`IMAGE_SSH_PUBLIC_KEY_TYPES`]).
#[must_use]
pub fn valid_guest_ssh_public_key(value: &str) -> bool {
    ssh_public_key_parts(value).is_some()
}

/// The type of the public key line `value` when it is one only some images
/// take ([`IMAGE_SSH_PUBLIC_KEY_TYPES`]).
#[must_use]
pub fn image_ssh_public_key_type(value: &str) -> Option<&'static str> {
    let algorithm = value.split_ascii_whitespace().next()?;
    IMAGE_SSH_PUBLIC_KEY_TYPES
        .into_iter()
        .find(|known| *known == algorithm)
}

/// The type of the public key line `value` when a guest does not take it:
/// one only some images take, which `extra`, the guest's own
/// ([`ImageView::extra_ssh_key_types`]), does not name.
#[must_use]
pub fn refused_ssh_public_key_type(extra: &[String], value: &str) -> Option<&'static str> {
    image_ssh_public_key_type(value).filter(|kind| !extra.iter().any(|taken| taken == kind))
}

/// The type and the key blob of the public key line `value`, of either
/// list of types; `None` for a line that is not one.
fn ssh_public_key_parts(value: &str) -> Option<(&str, Vec<u8>)> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    if value.len() > MAX_SSH_PUBLIC_KEY_BYTES
        || value != value.trim()
        || value.contains(['\r', '\n'])
    {
        return None;
    }
    let mut fields = value.split_ascii_whitespace();
    let (algorithm, encoded) = (fields.next()?, fields.next()?);
    if !SSH_PUBLIC_KEY_TYPES.contains(&algorithm)
        && !IMAGE_SSH_PUBLIC_KEY_TYPES.contains(&algorithm)
    {
        return None;
    }
    let blob = STANDARD.decode(encoded).ok()?;
    // The blob starts with the type again, as an SSH string: a big-endian
    // u32 length and the name. The key itself must follow it.
    let (named, key) = ssh_string(&blob)?;
    let whole = if algorithm == SSH_MLDSA44_ED25519 {
        ssh_string(key).is_some_and(|(key, rest)| {
            key.len() == SSH_MLDSA44_ED25519_KEY_BYTES && rest.is_empty()
        })
    } else {
        !key.is_empty()
    };
    (named == algorithm.as_bytes() && whole).then_some((algorithm, blob))
}

/// The SSH string `bytes` starts with (a big-endian u32 length and as many
/// bytes) and what follows it.
fn ssh_string(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    rest.split_at_checked(u32::from_be_bytes(*length) as usize)
}

/// The type and the SHA-256 fingerprint of a public key line
/// [`valid_guest_ssh_public_key`] accepts, the fingerprint as `ssh-keygen
/// -l` shows it (`SHA256:` and the unpadded base64 of the digest of the key
/// blob); `None` for a line it does not accept.
#[must_use]
pub fn ssh_public_key_fingerprint(value: &str) -> Option<(String, String)> {
    use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
    use sha2::{Digest as _, Sha256};

    let (algorithm, blob) = ssh_public_key_parts(value)?;
    Some((
        algorithm.to_owned(),
        format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&blob))),
    ))
}

/// Whether `value` is a guest hostname an instance request may carry:
/// a lowercase RFC 1123 name of at most 253 bytes, with dot-separated labels
/// of 1 to 63 letters, digits and hyphens starting and ending with a letter
/// or digit.
#[must_use]
pub fn valid_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
        })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetPowerStateRequest {
    #[serde(deserialize_with = "known")]
    pub state: PowerState,
}

/// Select a different size on the instance's host, in place.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeInstanceRequest {
    /// A size of the instance's host, as listed by `ListInstanceUpgrades`.
    pub offering_id: String,
    /// Whether the target must be a downgrade, of the compute, the disk or
    /// both.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub downgrade: bool,
    /// The most of the existing trial hold that may move to cash at enqueue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_trial_hold_transfer_microusd: Option<u64>,
    /// The root disk the instance has afterwards: its present one, the
    /// target size's standard one, or a size aligned to the target's storage step, at most
    /// [`crate::root_disk::MAX_ROOT_DISK_MULTIPLE`] times the standard one.
    /// A smaller one than now needs `downgrade`. Absent, the larger of the
    /// first two. A backend before it refuses the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_bytes: Option<u64>,
}

/// Move an instance to another host of its LAN mesh (item 295b): it is
/// stopped for the copy of its disk, which a new instance on the other host
/// takes, with a new ID, the instance's address, port forwards and HTTP
/// proxy names; the instance is then deleted, and its backups stay.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MoveInstanceRequest {
    /// An offering of another host of the instance's LAN mesh, as
    /// `ListInstanceMeshHosts` lists the hosts, or another offering of its
    /// own host, whose root disk is at least the instance's.
    pub offering_id: String,
    /// Which host it goes to (item 317b): its own host, on another of its
    /// offerings, or another host of its LAN mesh. None, the default, is
    /// another host of its LAN mesh, and its own host only when none of
    /// the offering can take it. A backend before item 317b refuses the
    /// field, so it is sent only when chosen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<CloneHost>,
    /// The moved instance's snapshot reserve (item 340), as
    /// [`CreateInstanceRequest::snapshot_reserve_percent`]. Absent keeps the
    /// source's setting, lowered to fit the disk the copy holds. A
    /// percentage that leaves the guest less than the disk it is copied
    /// from is refused (422 `snapshot_reserve_too_large`). A backend before
    /// it refuses the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_percent: Option<u8>,
    /// Fixed snapshot reserve, as [`CreateInstanceRequest::snapshot_reserve_bytes`].
    /// Omitting both reserve fields keeps the existing setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_bytes: Option<u64>,
    /// The new instance's root disk, as
    /// [`CreateInstanceRequest::root_disk_bytes`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_bytes: Option<u64>,
}

/// The answer to a move (item 295b): its job, whose resource is the new
/// instance, and whether the guest keeps its identity.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MoveInstanceAccepted {
    #[serde(flatten)]
    pub job: JobAccepted,
    /// The guest keeps its cloud-init identity: its first boot does not run
    /// again. Otherwise its hostname and the network settings cloud-init
    /// manages are written again, and its SSH host keys stay. False from a
    /// backend of before.
    #[serde(default)]
    pub keeps_guest_identity: bool,
}

/// What a move of an instance to an offering would do (item 295b): whether
/// the guest keeps its identity on every host of the offering that could
/// take it. The move's answer says what it did.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceMovePreview {
    #[serde(default)]
    pub keeps_guest_identity: bool,
    /// The snapshot reserve the moved instance gets on the offering's
    /// hosts, in bytes (item 295c).
    #[serde(default)]
    pub snapshot_reserve_bytes: u64,
    /// The percentage the moved instance gets, lowered from the source's
    /// percentage if its disk needs the room. None for the default rule
    /// or a fixed size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_percent: Option<u8>,
    /// The reserve is lower than the source's setting or the default rule
    /// wants, to fit the disk the copy holds.
    #[serde(default)]
    pub snapshot_reserve_lowered: bool,
    /// The receiving hosts take snapshots.
    #[serde(default)]
    pub snapshots_supported: bool,
    /// The source's live snapshots, which end with its deletion.
    #[serde(default)]
    pub deletes_snapshots: u32,
    /// The instance creation charge the move takes; none from a backend of
    /// before. A move keeps its address, so no setup fee of one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_charge_microusd: Option<u64>,
    /// What the moved instance holds of the balance, as a new instance
    /// does, until the source's own hold ends with it; none from a backend
    /// of before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance_reservation_microusd: Option<u64>,
    /// The disk the guest is shrunk to, when the move's is smaller than its
    /// own; none when it is not, and from a backend of before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shrinks_disk_to_bytes: Option<u64>,
}

/// The query of `GetInstanceMovePreview`: the backend ignores a parameter
/// it does not know.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MovePreviewQuery {
    pub offering_id: String,
    /// The host the move would go to, as [`MoveInstanceRequest::host`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<CloneHost>,
    /// The snapshot reserve the move would name (item 340), as
    /// [`MoveInstanceRequest::snapshot_reserve_percent`]: the preview then
    /// gives that percentage's reserve, or the move's refusal. A backend
    /// before it ignores it and previews the carried setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_percent: Option<u8>,
    /// Fixed snapshot reserve, as [`CreateInstanceRequest::snapshot_reserve_bytes`].
    /// Omitting both reserve fields keeps the existing setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_bytes: Option<u64>,
    /// The root disk the move would name
    /// ([`MoveInstanceRequest::root_disk_bytes`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_bytes: Option<u64>,
}

/// Which sizes to include in the resize options for an instance.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceUpgradeQuery {
    /// Include eligible downgrades.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_downgrades: bool,
    /// Include each size's other root disks, one entry for each, and the
    /// present size's; the smaller ones with `include_downgrades`. Without it a size has one entry, at the disk a
    /// resize that names none gives.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_disk: bool,
    /// Include each size with this root disk too, where the size takes it
    /// ([`UpgradeInstanceRequest::root_disk_bytes`]): the quote of a disk
    /// that is not among those listed by default. A whole-MiB query also
    /// includes the next aligned size where it fits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_bytes: Option<u64>,
}

/// A size available for resize on the instance's host.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct InstanceUpgradeView {
    pub offering_id: String,
    pub cpu_tier: CpuTier,
    pub vcpu_count: u32,
    pub memory_bytes: u64,
    /// The root disk the instance has afterwards, which the prices include.
    pub root_disk_bytes: u64,
    /// The size's standard root disk; only with
    /// [`InstanceUpgradeQuery::include_disk`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard_root_disk_bytes: Option<u64>,
    /// The custom root disk size step, for disk-inclusive quotes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_step_bytes: Option<u64>,
    /// What the base price holds for the disk above the standard one; only
    /// with [`InstanceUpgradeQuery::include_disk`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_extra_microusd_per_month: Option<u64>,
    /// What the base price saves for the disk below standard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_discount_microusd_per_month: Option<u64>,
    pub base_price_microusd_per_month: u64,
    pub full_utilization_price_microusd_per_month: u64,
    /// What the resize adds to the instance's hold.
    pub balance_reservation_increase_microusd: u64,
    /// What a successful downgrade gives back from the instance's hold.
    #[serde(default)]
    pub balance_reservation_decrease_microusd: u64,
    /// The existing trial hold that would move to cash at enqueue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_hold_transfer_microusd: Option<u64>,
    /// Whether the resize is a downgrade, of the compute, the disk or both.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub downgrade: bool,
    /// Whether its host has room for the size on the instance's root pool
    /// right now, beside what the instance holds already.
    pub available: bool,
}

/// What changing a cloud instance's public address costs and gives, and whether its host has room
/// for the new side now (`ListInstanceAddressChanges`): one entry, or none when the instance
/// cannot change its address.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct InstanceAddressChangeView {
    /// The side it changes to: `true` changes up to a Dedicated IP (`ChangeGateway` with
    /// `dedicated_ip`), `false` down to the host's Shared IP (`tier` `shared_ip`).
    pub dedicated_ip: bool,
    /// The instance creation charge the change costs.
    pub charge_microusd: u64,
    /// The one-time setup fee of a Dedicated IP, charged beside it; 0 for a change down.
    pub setup_fee_microusd: u64,
    /// The monthly price of the Dedicated IP the instance would pay; 0 for a change down.
    pub address_microusd_per_month: u64,
    /// The traffic rate per TB the instance would pay after the change: the provider's rate
    /// times the new side's factor, rounded up.
    pub combined_microusd_per_tib: u64,
    /// For a change down, the incoming ports a slice of the host's Shared IP has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_ip_ports: Option<u16>,
    /// The bandwidth limit after the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<BandwidthView>,
    /// Whether the host has an address or a slice free for the new side right now. Nothing is
    /// held: what is free now may not be when the change is asked for.
    pub available: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReinstallInstanceRequest {
    pub image_id: Uuid,
    pub ssh_public_keys: Vec<String>,
    pub cloud_init: Option<String>,
    pub hostname: Option<String>,
    pub startup_command: Option<String>,
    /// As [`CreateInstanceRequest::ssh_key_ids`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_ids: Option<Vec<Uuid>>,
    /// Consent to the backup of the instance's disk that a reinstall of an
    /// older instance takes first ([`InstanceView::deletion_safety`], item
    /// 267): charged at its destination's prices and kept from the renter's
    /// deletion for the tier's lock. Without it such a reinstall answers
    /// 409 `forced_backup_required`, naming the backup and its cost.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_forced_backup: bool,
    /// The snapshot reserve of the disk the reinstall makes, as
    /// [`CreateInstanceRequest::snapshot_reserve_percent`]. Absent keeps the
    /// instance's setting. A backend
    /// before it refuses the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_percent: Option<u8>,
    /// Fixed snapshot reserve, as [`CreateInstanceRequest::snapshot_reserve_bytes`].
    /// Omitting both reserve fields keeps the existing setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_bytes: Option<u64>,
    /// The exact build of `image_id` to install instead of the current one
    /// of the host's level: only for the platform's `image_refresh`
    /// account (item 363), which tests a staged build before it is
    /// published; anyone else gets 403. A backend before it refuses the
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<Uuid>,
}

/// Reset an instance's SSH access through cloud-init (`ResetInstanceAccess`): at the guest's next
/// boot, which the reset starts, a one-time part appends the keys to root's `authorized_keys`, lets
/// root in over SSH by key, applies the platform's network data again and, with `firewall`, stops
/// the guest's firewall for that boot. A VM only; a stopped one is started.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResetInstanceAccessRequest {
    /// The account's saved keys to install, as
    /// [`CreateInstanceRequest::ssh_key_ids`]: absent installs every saved
    /// key, empty none of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_ids: Option<Vec<Uuid>>,
    /// Keys to install besides the saved ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_public_keys: Vec<String>,
    /// Stop the guest's firewall (ufw, firewalld, nftables, iptables) for
    /// the boot; it starts again at the next.
    #[serde(default)]
    pub firewall: bool,
}

/// Take a snapshot of an instance's root disk on its host (`CreateInstanceSnapshot`, item 298 of
/// the platform). Not a backup: the host keeps it, and removes it when it needs the space.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInstanceSnapshotRequest {
    /// 1 to 64 of `A-Z a-z 0-9 . _ -`, unique among the instance's live
    /// snapshots; `snapshot-<sequence>` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// One snapshot of an instance's root disk (item 298 of the platform).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceSnapshotView {
    pub snapshot_id: Uuid,
    pub name: String,
    /// Its number among the instance's snapshots, 1 and up, never used again.
    pub sequence: u32,
    /// `creating`, `ready`, `deleting`, `ended` or `failed`; a later release
    /// may add others.
    pub state: String,
    /// When the host took it; absent while it is being taken.
    #[serde(default)]
    pub taken_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub ended_at: Option<DateTime<Utc>>,
    /// Why it ended: `deleted`, `replaced` (by a newer one past the limit),
    /// `evicted_for_space` (its host needed the space), `reinstall`,
    /// `redeploy`, `upgrade`, `instance_deleted`, `move`, `lost` or
    /// `dropped`; a later release may add others.
    #[serde(default)]
    pub ended_reason: Option<String>,
    /// What the root held when it was taken, the most the snapshot ever
    /// holds; absent while it is being taken, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// Of the newest snapshot that stays (creating or ready), once it has a
    /// size: whether it fits the disk's snapshot reserve, which keeps it
    /// from eviction. Older snapshots are evicted first whatever their size,
    /// and have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fits_reserve: Option<bool>,
}

/// An instance's snapshots (`ListInstanceSnapshots`, item 298 of the platform): the live ones and
/// those that ended in the last 7 days, newest first, with what they hold on the host.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceSnapshotsView {
    pub snapshots: Vec<InstanceSnapshotView>,
    /// What the instance's snapshots hold on its host beyond its root's
    /// own data, as last measured; absent before the first measuring.
    #[serde(default)]
    pub held_bytes: Option<u64>,
    #[serde(default)]
    pub measured_at: Option<DateTime<Utc>>,
    /// The live snapshots the instance keeps: a new one past it replaces
    /// the oldest.
    pub maximum_snapshots: u32,
    /// Whether the instance takes snapshots: its host does, and its disk
    /// keeps a snapshot reserve.
    pub snapshots_supported: bool,
    /// The disk's snapshot reserve (item 298 of the platform): 0 keeps
    /// none, and the instance takes no snapshots. Absent from older
    /// backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_bytes: Option<u64>,
}

/// Boot an instance into the platform's rescue system (`RescueInstance`): root logs in over SSH
/// with these keys, by key only. A VM only.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RescueInstanceRequest {
    /// The account's saved keys root logs in with, as
    /// [`CreateInstanceRequest::ssh_key_ids`]: absent takes every saved
    /// key, empty none of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_ids: Option<Vec<Uuid>>,
    /// Keys besides the saved ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_public_keys: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateGatewayKeysRequest {}

/// Give an instance another name ([`InstanceView::name`]). Only the
/// website and the CLI show it: the guest and its hostname stay as they
/// are.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RenameInstanceRequest {
    /// The new name, by the rules of a hostname ([`valid_hostname`]).
    pub name: String,
}

/// The most tags an instance carries ([`InstanceView::tags`]).
pub const MAXIMUM_INSTANCE_TAGS: usize = 20;

/// The longest tag, in bytes (each a character of [`valid_tag`]).
pub const MAXIMUM_TAG_BYTES: usize = 32;

/// The most tags a list's `tag` filter names.
pub const MAXIMUM_TAG_FILTERS: usize = 5;

/// What a tag is, in the API's words: the 400 of a tag that is none.
pub const TAG_RULE: &str = "a tag is 1 to 32 lowercase letters, digits, hyphens (-), underscores (_), dots (.) and colons (:), not . or .. alone";

/// Whether `tag` is valid: 1 to [`MAXIMUM_TAG_BYTES`] lowercase ASCII
/// letters, digits, `-`, `_`, `.` and `:` (`env:prod`, `team-a`), excluding
/// `.` and `..`. Other cases are refused rather than converted.
#[must_use]
pub fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag != "."
        && tag != ".."
        && tag.len() <= MAXIMUM_TAG_BYTES
        && tag.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.' | b':')
        })
}

/// `tags` as a set: each checked by [`valid_tag`], duplicates folded,
/// sorted.
///
/// # Errors
///
/// The 400's words for the first that is no tag, naming `field`.
pub fn tag_set(field: &str, tags: &[String]) -> Result<Vec<String>, String> {
    if let Some(bad) = tags.iter().find(|tag| !valid_tag(tag)) {
        return Err(format!(
            "{field} holds {bad:?}, which is no tag: {TAG_RULE}"
        ));
    }
    let mut set = tags.to_vec();
    set.sort_unstable();
    set.dedup();
    Ok(set)
}

/// Add tags to an instance and remove others ([`InstanceView::tags`]),
/// which only its renter (and the operators) see: never its host, its
/// provider or a public read. A tag it has already is added again without
/// a change, one it lacks is removed without one; a tag named twice counts
/// once. The instance carries at most [`MAXIMUM_INSTANCE_TAGS`] after the
/// change.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TagInstanceRequest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove: Vec<String>,
}

/// One of the account's tags with how many of its instances that are not
/// deleted carry it (`GET /v1/instances/tags`, `ListInstanceTags`, at most
/// 500, the first by tag, and beside them the account's redundant tags
/// those leave out, at most 500 more, each with its count, 0 when no such
/// instance carries it): what the lists' tag filters offer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceTagView {
    pub tag: String,
    pub instance_count: u32,
    /// Whether the tag is redundant (`SetTagRedundant`): the account's
    /// instances that carry it are kept on different hosts. False from
    /// older backends.
    #[serde(default)]
    pub redundant: bool,
}

/// Mark an account's tag redundant or clear the flag (`SetTagRedundant`).
/// Instances carrying it must be on different hosts. Marking is refused
/// while two share a host; clearing is always allowed. Only the renter and
/// operators see the flag.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetTagRedundantRequest {
    pub redundant: bool,
}

#[allow(clippy::option_option)] // Presence distinguishes preserve, clear and set.
fn nullable_string_patch<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

/// Replace all the instance's app subdomains. Ports select existing public
/// forwards for shared IPv4, or guest service ports for dedicated IPv4.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetHttpProxyRequest {
    pub entries: Vec<HttpProxyEntry>,
}

/// Create one app domain, or update the active original named by `previous_subdomain`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SaveHttpProxyEntryRequest {
    #[serde(default)]
    pub previous_subdomain: Option<String>,
    pub entry: HttpProxyEntry,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpProxyEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_http_to_https: Option<bool>,
    /// Send a PROXY protocol v2 header with the client's address at the start
    /// of each connection to the guest; omitted keeps the saved value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_proxy_protocol: Option<bool>,
    #[serde(
        default,
        deserialize_with = "nullable_string_patch",
        skip_serializing_if = "Option::is_none"
    )]
    pub custom_hostname: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "nullable_string_patch",
        skip_serializing_if = "Option::is_none"
    )]
    pub routing_hostname: Option<Option<String>>,
    #[serde(default, deserialize_with = "known_option")]
    pub protocol: Option<HttpProxyProtocol>,
    pub subdomain: String,
    pub port: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HttpProxyEntryView {
    #[serde(default = "crate::http_proxy::default_redirect_http_to_https")]
    pub redirect_http_to_https: bool,
    /// Whether each connection to the guest starts with a PROXY protocol v2
    /// header; false on older servers.
    #[serde(default)]
    pub send_proxy_protocol: bool,
    /// The address the guest sees the PROXY header's connections come from
    /// (with the header on); omitted when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_source_ipv4: Option<String>,
    #[serde(default)]
    pub custom_hostname: Option<String>,
    #[serde(default)]
    pub routing_hostname: Option<String>,
    #[serde(default)]
    pub cname_target: Option<String>,
    /// Whether customer DNS setup is required; unknown on older servers.
    #[serde(default)]
    pub cname_setup_required: Option<bool>,
    /// The TXT record that proves the hostname for the account instead of
    /// the CNAME, e.g. at an apex: its name (`_ghostrack.<hostname>`) and
    /// value (`ghostrack-verify=<token>`). Set with `cname_target` once the
    /// account has a token for the name; omitted by older servers.
    #[serde(default)]
    pub txt_name: Option<String>,
    #[serde(default)]
    pub txt_value: Option<String>,
    #[serde(default)]
    pub protocol: HttpProxyProtocol,
    pub subdomain: String,
    pub port: u16,
    pub guest_port: Option<u16>,
    pub url: Option<String>,
    pub status: HttpProxyStatus,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HttpProxyProtocol {
    #[default]
    Http,
    Https,
    #[serde(rename = "https_terminated")]
    HttpsTerminated,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HttpProxyStatus {
    PendingDns,
    PendingCertificate,
    PendingNode,
    Active,
    Unavailable,
    Conflict,
    Retired,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HttpProxyView {
    pub capacity: u32,
    /// Deprecated compatibility field; always None. History uses age retention.
    #[serde(default)]
    pub reservation_capacity: Option<u32>,
    pub node_domain: Option<String>,
    pub ready: bool,
    pub error: Option<String>,
    pub entries: Vec<HttpProxyEntryView>,
    /// The HTTP proxy's connection limits for the instance's apps (item
    /// 229). Absent from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<HttpProxyLimitsView>,
}

/// The connections the HTTP proxy holds at once for one app, and for one
/// visitor address (item 229).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HttpProxyLimitsView {
    /// Per app (HTTP and HTTPS ended at the proxy).
    pub per_app: u32,
    /// Per HTTPS passthrough app.
    pub per_passthrough_app: u32,
    /// Per visitor address.
    pub per_visitor: u32,
    /// The instance's own, across its apps and names (item 307): its
    /// origin connections through the proxy. Absent from older backends,
    /// and where the instance has no cap (a dedicated gateway's rental, a
    /// home instance without a live lease).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_instance: Option<u32>,
}

/// Change where ports of a shared IP instance's slice are forwarded to:
/// each named public port to the instance's port given; the others stay.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetPortForwardsRequest {
    /// At least one, each public port once, every one of the instance's
    /// slice ([`InstanceView::port_forwards`]).
    pub forwards: Vec<PortForwardChange>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PortForwardChange {
    pub public_port: u16,
    /// 0 to 65535; 0 closes the public port.
    pub guest_port: u16,
}

/// One public port of a shared IP instance, TCP and UDP, and the port of
/// the instance it is forwarded to.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PortForwardView {
    pub public_port: u16,
    /// 0: closed.
    pub guest_port: u16,
    /// An app route selects the guest port, which then takes TCP only
    /// through the proxy; UDP is forwarded as before. False from a backend
    /// of before.
    #[serde(default)]
    pub proxied: bool,
}

/// `ports` ports in a row from `first_port`.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PortRangeView {
    pub first_port: u16,
    pub ports: u16,
}

impl PortRangeView {
    /// The last port of the range.
    #[must_use]
    pub fn last_port(&self) -> u16 {
        self.first_port.saturating_add(self.ports.saturating_sub(1))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ImageView {
    pub image_id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub architecture: String,
    pub minimum_disk_bytes: u64,
    /// The least memory a size needs to run this image; 0 for none.
    #[serde(default)]
    pub minimum_memory_bytes: u64,
    /// The operating system's family ([`is_os_family`]: `debian`,
    /// `ubuntu`, `rocky`), which the website shows its icon by; none for
    /// an image of none, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_family: Option<String>,
    /// The least x86-64 level (1 to 4) a host's CPUs must meet to run the
    /// image: the lowest level it has a build of. A host of a higher level
    /// gets the build of the highest level it meets. None in an instance's
    /// view, and from older backends, which is level 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x86_64_level: Option<u8>,
    /// The SSH key types its sshd takes beside [`SSH_PUBLIC_KEY_TYPES`], of
    /// [`IMAGE_SSH_PUBLIC_KEY_TYPES`]; every current build of the image does. In an
    /// instance's view, those a reset of its SSH access installs: its own build's,
    /// none while its host's agent does not take them. None from older backends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_ssh_key_types: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of the API's instance view"
)]
pub struct InstanceView {
    /// The installed rental template, when the root was created from one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,

    pub instance_id: Uuid,
    pub offering_id: String,
    /// The backup this VM was created from, if any; an in-place restore
    /// shows in `last_restore` instead.
    pub restored_from_backup_id: Option<Uuid>,
    /// The instance this one was cloned from over the LAN mesh (item
    /// 295a), if any; none from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copied_from_instance_id: Option<Uuid>,
    /// The guest's hostname as the platform last set it: at the creation
    /// or the last reinstall. The guest's owner may change it inside.
    pub hostname: String,
    /// What the renter calls the instance: preset from the hostname at the
    /// creation and changed with `RenameInstance`, by the rules of a
    /// hostname ([`valid_hostname`]). Only a name the website and the CLI
    /// show; it never reaches the guest. Empty from older backends, which
    /// [`InstanceView::display_name`] reads as the hostname.
    #[serde(default)]
    pub name: String,
    /// The renter's tags of the instance, sorted ([`valid_tag`], at most
    /// [`MAXIMUM_INSTANCE_TAGS`]): set at the creation and changed with
    /// `TagInstance`. Only the renter and the operators see them, never its
    /// host or provider. Empty from older backends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Those of [`Self::tags`] that are redundant (`SetTagRedundant`),
    /// sorted: they keep the instance on another host than their other
    /// instances. Empty from older backends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redundant_tags: Vec<String>,
    /// The catalog image the root disk now holds: the image of the creation
    /// or the last reinstall, or the image of the backup the instance was
    /// created from or last restored from.
    #[serde(default)]
    pub image: Option<ImageView>,
    #[serde(default)]
    pub provider_id: Option<Uuid>,
    #[serde(default)]
    pub provider_name: String,
    /// The provider's account alias, shown beside a name it chose (item
    /// 82); empty from older backends.
    #[serde(default)]
    pub provider_alias: String,
    #[serde(default)]
    pub host_mode: Option<HostMode>,
    /// The instance host's configured upload speed in Mbit/s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_uplink_mbit: Option<u32>,
    /// The x86-64 level (1 to 4) the instance's host's CPUs meet, as its
    /// agent last reported it: a reinstall offers the images of this level
    /// or below. None where the host never reported one (level 1), and
    /// from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_x86_64_level: Option<u8>,
    /// The location code of the instance's host.
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub location_name: String,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub cpu_tier: Option<CpuTier>,
    #[serde(default)]
    pub vcpu_count: u32,
    #[serde(default)]
    pub memory_bytes: u64,
    /// Whether `memory_bytes` grew with its host's RAM per vCPU (item 272)
    /// while the instance ran: its guest has the RAM of before until it is
    /// restarted from the platform. Absent (false) otherwise and from older
    /// backends.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub memory_restart_pending: bool,
    pub root_disk_bytes: u64,
    /// The kind of drive below the instance's root disk: its own root
    /// pool's ([`crate::hypervisor::drive_kind`]). Absent where the pool's
    /// devices are not known, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_kind: Option<DriveKind>,
    /// The storage grid used when making a new guest root on this pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_step_bytes: Option<u64>,
    #[serde(default)]
    pub firmware: Option<GuestFirmware>,
    /// `Provisioning` also while a restore rebuilds the root: from when its
    /// host begins to write the disk, with the guest stopped, until the
    /// restore has finished and started the guest again if it ran.
    pub state: InstanceState,
    pub desired_power_state: PowerState,
    /// Whether the instance can be paused ([`PowerState::Paused`]): its
    /// host's agent pauses, and the instance is of a kind that can. False
    /// from older backends.
    #[serde(default)]
    pub pause_supported: bool,
    /// Whether the instance still holds its host capacity, which deleting and
    /// reinstalling it need. A failed instance keeps it after a failed
    /// reinstall, and a failed creation only until its cleanup frees it.
    pub holds_capacity: bool,
    pub public_ipv4: Option<String>,
    /// The instance's public IPv6, a /128 address or a /80 network, once
    /// its guest is configured with it. Absent without one, and from older
    /// backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ipv6: Option<String>,
    /// Whether the instance, which has no IPv6, can be given one now
    /// (`AddInstanceIpv6`). False from older backends.
    #[serde(default)]
    pub ipv6_available: bool,
    pub gateway_tier: Option<GatewayTier>,
    /// The location of the gateway a home instance is reached through,
    /// once it is placed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_location: Option<String>,
    /// The assigned shared gateway's currently advertised base and traffic
    /// prices. Available on instance detail when the catalog prices it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_gateway_offer: Option<GatewayOfferSelection>,
    /// Whether a change of the gateway (`ChangeGateway`,
    /// `MoveGatewayLocation`) costs nothing now: the gateway is being taken
    /// out of service and the instance's owner was asked to move the
    /// instance off it (the notification `gateway_move_requested`), which is
    /// the platform's decision and not the renter's. Absent (false) for
    /// every other instance and from older backends.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gateway_change_free: bool,
    /// For a shared IP instance, the ports of `public_ipv4` that are its,
    /// TCP and UDP, each with the port of the instance it is forwarded to,
    /// in the order of the public ports: a home instance's of its gateway's
    /// address, a cloud instance's of its host's (whose `gateway_tier` is
    /// absent). Changed with `SetPortForwards`. Empty for every other
    /// instance and from older backends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_forwards: Vec<PortForwardView>,
    /// TCP ports that take traffic only through the HTTP proxy. Included
    /// on single-instance reads for an instance with its own IPv4 address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxied_tcp_ports: Vec<u16>,
    /// A Shared IP instance's firewall: enabling it closes every port of
    /// `port_forwards` (guest port 0) but those to 22 and those an HTTP
    /// route uses; disabling it opens the closed ones again at their
    /// default. False for every other instance and from older backends.
    #[serde(default)]
    pub firewall: bool,
    /// For a shared IP instance, the source ports of `public_ipv4` its
    /// outgoing connections leave from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outgoing_ports: Option<PortRangeView>,
    /// The traffic rate in effect: the provider's for a cloud instance, the
    /// gateway tier's for a home instance.
    pub network_microusd_per_tib: u64,
    /// The instance's bandwidth limit as applied: a cloud instance's on its
    /// host, a home instance's the lower of its gateway's and its host's.
    /// Absent from older backends.
    #[serde(default)]
    pub bandwidth: Option<BandwidthView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_bandwidth: Option<GatewayBandwidthView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_bandwidth: Option<CloudBandwidthView>,
    /// Whether the instance may send mail straight to other mail servers
    /// (TCP port 25) and submit it at a mail service (465 and 587). It may
    /// not unless the operator lifted the block for the account on its
    /// owner's request through support; the mail services' HTTPS APIs are
    /// open to every instance.
    #[serde(default)]
    pub outgoing_mail_allowed: bool,
    /// Whether the instance may reach plain SIP (TCP and UDP port 5060). It
    /// may not unless the operator lifted the block for the account on its
    /// owner's request through support; SIP over TLS (5061) is open to
    /// every instance. Absent from older backends.
    #[serde(default)]
    pub outgoing_sip_allowed: bool,
    pub created_at: DateTime<Utc>,
    pub billing_started_at: Option<DateTime<Utc>>,
    /// When billing ends or ended: at the deletion, or earlier or ahead,
    /// such as at a provider's retirement deadline or when the account's
    /// balance ran out.
    #[serde(default)]
    pub billing_ended_at: Option<DateTime<Utc>>,
    /// When the instance was deleted.
    #[serde(default)]
    pub deleted_at: Option<DateTime<Utc>>,
    pub balance_reservation_microusd: u64,
    /// Provider-initiated termination notice, if this rental was active when
    /// its host entered planned retirement.
    pub provider_termination: Option<InstanceProviderTerminationView>,
    #[serde(default)]
    pub pricing: Option<InstancePricingView>,
    /// The instance's monthly estimate: its projected 30 days, the total of its usage's
    /// projection ([`InstanceProjectionView::total_microusd`]: its base, its traffic and its kept
    /// backups, from the average of what it was charged over the past 30 days), refreshed once a
    /// day. None for a deleted or failed instance, one not estimated yet, and from older
    /// backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_estimate_microusd: Option<u64>,
    /// The newest pending or running job of the instance or its backups,
    /// such as a restore, while one runs; a backup's deletion, which runs
    /// beside the instance's other jobs, only when no other job runs.
    #[serde(default)]
    pub active_job: Option<InstanceActiveJobView>,
    /// The newest in-place restore of a backup that succeeded.
    #[serde(default)]
    pub last_restore: Option<InstanceRestoreView>,
    /// Which backups of this instance its host has room for, as offerings
    /// show them for their hosts: a local backup needs a backup pool that
    /// holds its artifact. Other backups on the host, in progress or stored
    /// there until deleted, can still leave too little room for one. Absent
    /// from older backends.
    #[serde(default)]
    pub backup_limits: Option<OfferingBackupLimitsView>,
    /// What cloud-init in the guest reported once it finished the guest's
    /// latest boot. Absent until a boot's cloud-init has finished, from a
    /// reinstall or restore until the new system's has, and for guests
    /// whose platform settings predate the report.
    #[serde(default)]
    pub guest_initialization: Option<GuestInitializationView>,
    /// The SLA the instance was rented with, which a provider's later SLA
    /// change does not touch. Absent from older backends.
    #[serde(default)]
    pub sla: Option<InstanceSlaView>,
    /// A VM or a container instance; a VM from older backends.
    #[serde(default)]
    pub kind: InstanceKind,
    /// A container instance's image and restart policy; absent for a VM.
    /// Its environment is never shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<ContainerInstanceView>,
    /// The operator's hold on the instance, while one holds: it is stopped
    /// and stays so until the hold is released. Absent otherwise, and from
    /// older backends.
    #[serde(default)]
    pub hold: Option<InstanceHoldView>,
    /// The limit or block on the instance's new outgoing connections, while
    /// one is in force. Absent otherwise, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_restriction: Option<InstanceEgressNotice>,
    /// The latest reset of the instance's SSH access and what the guest reported of it. Absent when
    /// there was none, and from older backends.
    #[serde(default)]
    pub access_reset: Option<AccessResetView>,
    /// The instance's rescue, once its rescue system started and until the rescue ends: it runs the
    /// platform's rescue system with its own disk attached, reached over SSH with the host key
    /// named here. Absent otherwise (a rescue still starting shows as its job), and from older
    /// backends.
    #[serde(default)]
    pub rescue: Option<RescueView>,
    /// The public key of the SSH server of the instance's console on its host (item 195), an
    /// `ssh-ed25519` line: `ghost instance console` keeps it and takes the console for that host's
    /// only. Absent while the host's agent has not sent one (an agent before item 195, whose
    /// consoles do not open), for a container instance, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_host_key: Option<String>,
    /// The connections the instance may hold at once, and one visitor
    /// address at once to it (item 229). Absent while the instance has no
    /// host or rental that caps it, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_limits: Option<ConnectionLimitsView>,
    /// When the instance is deleted, while its renter's deletion waits out
    /// its delay (item 267): it is off until then, and turning it on or
    /// keeping it (`CancelInstanceDelete`) cancels the deletion. Absent
    /// otherwise, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_at: Option<DateTime<Utc>>,
    /// What its age asks of a deletion, a reinstall and an in-place
    /// restore now (item 267). Absent for an instance younger than the
    /// first age, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deletion_safety: Option<DeletionSafetyView>,
    /// The instance's bandwidth limit without its renter's, and the renter's
    /// own (item 284). `bandwidth` stays the limit in force. Absent from
    /// older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_limits: Option<InstanceBandwidthLimitsView>,
    /// Whether the instance takes snapshots of its root disk (item 298 of
    /// the platform): its host does, and its disk keeps a snapshot reserve.
    /// False from older backends.
    #[serde(default)]
    pub snapshots_supported: bool,
    /// The renter's snapshot reserve in percent of the disk
    /// ([`CreateInstanceRequest::snapshot_reserve_percent`]); absent for the
    /// platform's default rule or a fixed setting, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_percent: Option<u8>,
    /// The configured fixed snapshot reserve, in bytes. The actual reserve
    /// is [`Self::snapshot_reserve_bytes`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_fixed_bytes: Option<u64>,
    /// The usable snapshot reserve, excluding any legacy disk alignment
    /// padding. Zero keeps none. Absent from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_reserve_bytes: Option<u64>,
    /// The disk as the guest sees it: [`Self::root_disk_bytes`] less the
    /// snapshot reserve and any legacy alignment padding. Absent from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bytes: Option<u64>,
    /// What the guest wrote of its disk, as its host last measured it,
    /// once an hour; a file the guest deleted counts until the guest trims
    /// it. Absent before the first measuring, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_used_bytes: Option<u64>,
    /// The smallest disk a clone or a move of the instance can have, where
    /// its host can shrink the copy: what its data and its image need. None
    /// where a copy needs the instance's own disk, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_minimum_disk_bytes: Option<u64>,
    /// What the instance's snapshots hold on its host beyond its disk's own
    /// data, measured with [`Self::disk_used_bytes`]; they may hold more
    /// than the reserve while the guest has not written its disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_bytes: Option<u64>,
    /// When the usage was measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_measured_at: Option<DateTime<Utc>>,
}

impl InstanceView {
    /// The container runtime, with Linux controls for a VM or an older view.
    #[must_use]
    pub fn runtime(&self) -> ContainerRuntime {
        self.container
            .as_ref()
            .map_or(ContainerRuntime::Linux, |container| container.runtime)
    }

    /// The snapshot reserve in percent of the disk it came to, which the
    /// default rule and a restore that had to lower it make other than the
    /// renter's setting; none from older backends.
    #[must_use]
    pub fn snapshot_reserve_effective_percent(&self) -> Option<f64> {
        let reserve = self.snapshot_reserve_bytes?;
        (self.root_disk_bytes > 0).then(|| {
            #[allow(clippy::cast_precision_loss, reason = "a share shown in percent")]
            let percent = reserve as f64 * 100.0 / self.root_disk_bytes as f64;
            percent
        })
    }
}

/// An instance's bandwidth limit as its offering gives it, and the lower one
/// its renter set (item 284), in Mbit/s, each direction. The limit in force
/// is the lower of the two ([`InstanceView::bandwidth`]).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceBandwidthLimitsView {
    /// The limit without the renter's; `None` when the instance has none.
    /// A renter's limit is accepted up to it.
    pub normal_mbit: Option<u32>,
    /// The limit the renter set; `None` when none is set.
    pub renter_mbit: Option<u32>,
}

/// `SetInstanceBandwidthLimit`: lower or restore an instance's bandwidth
/// limit (item 284).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetInstanceBandwidthLimitRequest {
    /// The new limit in Mbit/s, from 1 up to the instance's normal limit
    /// ([`InstanceBandwidthLimitsView::normal_mbit`]; 100,000 where it has
    /// none). `None` clears the renter's limit. Required on the wire: a
    /// missing field is refused, `null` clears, so a client that drops it
    /// never lifts a limit its renter set.
    #[serde(deserialize_with = "Option::deserialize")]
    pub limit_mbit: Option<u32>,
}

/// What an instance's age asks of a deletion, a reinstall and an in-place
/// restore (item 267): the platform's tier for its age.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DeletionSafetyView {
    /// How long a deletion waits, the instance turned off meanwhile.
    pub delete_delay_minutes: u32,
    /// How long a backup taken before a reinstall or restore is kept from
    /// its renter's deletion.
    pub backup_lock_days: u32,
    /// An in-place restore from a backup of the instance taken within this
    /// many days takes no backup first.
    pub restore_without_backup_days: u32,
    /// The age in days the instance is older than, which puts it in this
    /// tier; 0 from older backends.
    #[serde(default)]
    pub older_than_days: u32,
    /// The instance's disk is larger than the platform backs up before a
    /// reinstall or restore (item 291): neither takes a backup first.
    /// Absent (false) otherwise and from older backends.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backup_first_skipped: bool,
}

/// The connection limits of an instance (item 229).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ConnectionLimitsView {
    /// The connections the instance may hold at once, in and out together,
    /// on its host: its cloud host's router, or its home host, the LAN and
    /// internet mesh included.
    pub total: u32,
    /// The connections a home instance may hold at once through its shared
    /// gateway, in and out together. Absent on a dedicated gateway, for a
    /// cloud instance, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through_gateway: Option<u32>,
    /// The connections one visitor address may hold at once to the
    /// instance's forwarded ports and address.
    pub per_visitor: u32,
}

/// An instance's rescue (`RescueInstance`), once its rescue system has started.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RescueView {
    /// When the rescue system started.
    pub started_at: DateTime<Utc>,
    /// The rescue system's SSH host key, new for each rescue, as
    /// `known_hosts` takes it (`ssh-ed25519 AAAA...`).
    pub host_key_public: String,
    /// Its `SHA256:` fingerprint, as `ssh` prints it.
    pub host_key_fingerprint: String,
    /// The rescue system's release, such as `13.7-r1`.
    pub rescue_release: String,
}

/// Why the operator holds an instance: the facts and the rule they break.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceHoldView {
    pub reason: String,
    pub rule: String,
    pub held_at: DateTime<Utc>,
}

/// How far an instance's new outgoing connections are restricted. A level
/// a client of before does not know reads as [`Self::Unknown`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceEgressLevel {
    /// Slowed to a rate.
    Limited,
    /// Dropped.
    Blocked,
    #[serde(other)]
    Unknown,
}

/// A limit or block of an instance's new outgoing connections, as its
/// renter reads it: the level, why and since when.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceEgressNotice {
    pub level: InstanceEgressLevel,
    /// The facts, as the renter's notice gave them.
    pub reason: String,
    /// The rule an operator named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// When it reached this level.
    pub since: DateTime<Utc>,
}

/// The platform's execution runtime. Extra values can accompany older
/// clients' responses and are interpreted as unknown.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntime {
    #[default]
    Linux,
    FreeBsd,
    #[serde(other)]
    Unknown,
}

impl ContainerRuntime {
    /// Whether the instance takes Linux's image, disk and network controls.
    #[must_use]
    pub const fn linux_controls(self) -> bool {
        matches!(self, Self::Linux)
    }

    /// The saved stock's memory floor, with the runtime minimum for legacy metadata.
    #[must_use]
    pub fn minimum_memory(self, saved: Option<u64>) -> u64 {
        let runtime_floor = if self.known_managed() { 512 << 20 } else { 0 };
        saved.unwrap_or_default().max(runtime_floor)
    }

    #[must_use]
    pub const fn known_managed(self) -> bool {
        matches!(self, Self::FreeBsd)
    }

    #[must_use]
    pub const fn from_stock_init(init: StockImageInit) -> Self {
        match init {
            StockImageInit::Systemd | StockImageInit::Openrc => Self::Linux,
            StockImageInit::Rc => Self::FreeBsd,
            StockImageInit::Unknown => Self::Unknown,
        }
    }
}

/// What a container instance runs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ContainerInstanceView {
    #[serde(default)]
    pub runtime: ContainerRuntime,
    /// The image as the instance was created with it, in its canonical
    /// form ([`crate::container_image::ImageReference`]): a tag or a
    /// digest.
    pub image: String,
    /// `REGISTRY/REPOSITORY@sha256:HEX`: the image's digest the host
    /// resolved and pinned; absent until the creation's pull.
    #[serde(default)]
    pub image_digest: Option<String>,
    /// Whether the image and the settings here may not be what the host
    /// runs: a redeploy's last attempt was never reported, and its host has
    /// not said yet which container it kept. False from older backends.
    #[serde(default)]
    pub image_unknown: bool,
    /// The slug of the platform's stock image the instance runs
    /// ([`CreateContainerRequest::stock_image`]), whose `image` is then
    /// that image pinned by its digest; absent for an image of the
    /// renter's, and from older backends.
    #[serde(default)]
    pub stock_image: Option<String>,
    #[serde(default)]
    pub restart_policy: RestartPolicy,
    /// The renter's paths a redeploy keeps ([`CreateContainerRequest::volumes`]);
    /// empty from older backends.
    #[serde(default)]
    pub volumes: Vec<String>,
    /// The renter's entrypoint, command, user and working directory
    /// ([`CreateContainerRequest`]'s), which a redeploy keeps unless it
    /// gives others; absent where the image's own apply (a stock image
    /// has none), and from older backends. Its environment is never shown.
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default)]
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    /// Whether the container runs and how its process last ended, as its
    /// host last reported it; absent before its host has, and from older
    /// backends.
    #[serde(default)]
    pub status: Option<ContainerStatusView>,
}

/// A container instance's status as its host last reported it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ContainerStatusView {
    pub state: ContainerState,
    /// When its host starts it again by its restart policy, while it backs
    /// off.
    #[serde(default)]
    pub restart_at: Option<DateTime<Utc>>,
    /// How often its host started it again by its restart policy since it
    /// was last started.
    pub restarts: u32,
    /// How its process last ended; absent before it ended once.
    #[serde(default)]
    pub last_exit: Option<ContainerExitView>,
    /// When the backend received the report.
    pub reported_at: DateTime<Utc>,
}

/// Whether a container instance's container runs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerState {
    Running,
    /// Its process ended, and its host starts it again at the status's
    /// `restart_at`, by its restart policy.
    BackingOff,
    /// Off: stopped, or ended and not started again by its restart policy.
    Stopped,
    /// A state of a newer backend, which this release does not know.
    #[serde(other)]
    Unknown,
}

/// How a container instance's process last ended.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ContainerExitView {
    /// Its exit code, when it exited by itself.
    #[serde(default)]
    pub code: Option<i32>,
    /// The signal that ended it.
    #[serde(default)]
    pub signal: Option<i32>,
    pub reason: ContainerExitCause,
    /// When its host learned of it.
    pub at: DateTime<Utc>,
}

/// Why a container instance's process last ended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerExitCause {
    /// The process ended by itself.
    Exited,
    /// It ended after a stop command.
    Stopped,
    /// The init could not start it.
    Error,
    /// The creation's unpack boot put the image on the root disk.
    Unpacked,
    /// Its guest ended without the init's report: a crash, a panic, or a
    /// reboot or power-off by the process.
    Crashed,
    /// A stock image's init system powered off (`poweroff` inside it): the
    /// instance stays stopped whatever its restart policy.
    Poweroff,
    /// A stock image's init system rebooted (`reboot` inside it): its host
    /// started it again after 1 s.
    Reboot,
    /// A cause of a newer backend, which this release does not know.
    #[serde(other)]
    Unknown,
}

/// The init system a stock image runs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StockImageInit {
    Systemd,
    /// `OpenRC`, under busybox init.
    Openrc,
    /// FreeBSD rc, used for staged canary candidates.
    Rc,
    /// An init system of a newer backend, which this release does not know.
    #[serde(other)]
    Unknown,
}

/// One of the platform's stock images available for container instances.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StockImage {
    /// `<name>-<version>`, such as `debian-13`: what a renter names it by.
    pub slug: String,
    pub display_name: String,
    /// `ghcr.io/ghostrack-io/<name>@sha256:HEX`: the image pinned by its
    /// digest.
    pub reference: String,
    pub init_system: StockImageInit,
    /// The signal on which its init system shuts down, 1 to 64.
    pub stop_signal: u8,
    /// The user whose `~/.ssh/authorized_keys` the instance's SSH keys go
    /// to.
    pub ssh_user: String,
    /// The least memory an instance of it is given.
    pub minimum_memory_bytes: u64,
    /// The least guest-visible root disk the image needs, after any snapshot
    /// reserve. Absent when the image does not specify a minimum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_disk_bytes: Option<u64>,
    /// The x86-64 microarchitecture level its distribution is built for,
    /// 1 to 4, which its host's CPU must have.
    pub x86_64_level: u8,
    /// Its distribution's family ([`is_os_family`]), as
    /// [`ImageView::os_family`]; none in a configuration stored before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_family: Option<String>,
    /// The SSH key types its sshd takes beside [`SSH_PUBLIC_KEY_TYPES`], of
    /// [`IMAGE_SSH_PUBLIC_KEY_TYPES`]; as measured in its release. None in a
    /// configuration stored before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_ssh_key_types: Vec<String>,
}

/// A preconfigured application available as a rental.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RentalTemplateView {
    pub slug: String,
    pub display_name: String,
    /// The instance type the template installs on.
    pub kind: InstanceKind,
    /// The underpinning VM image, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stock_image: Option<String>,
    /// The least memory the recipe and its base image need.
    #[serde(default)]
    pub minimum_memory_bytes: u64,
    /// The least guest-visible root disk the recipe and base image need.
    #[serde(default)]
    pub minimum_disk_bytes: u64,
    pub guest_ports: Vec<u16>,
    /// The recipe's configured kept paths, used on rent and redeploy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept_paths: Vec<String>,
}

/// A stock image a container instance may run (`ListContainerImages`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ContainerImageView {
    #[serde(default)]
    pub runtime: ContainerRuntime,
    /// What [`CreateContainerRequest::stock_image`] names.
    pub slug: String,
    pub display_name: String,
    /// The image pinned by its digest.
    pub reference: String,
    pub init_system: StockImageInit,
    /// An offering with less memory does not take it.
    pub minimum_memory_bytes: u64,
    /// The least guest-visible root disk the image needs, after any snapshot
    /// reserve. Absent when the image does not specify a minimum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_disk_bytes: Option<u64>,
    /// The x86-64 level its host's CPU must have; only hosts that have it
    /// are given it.
    pub x86_64_level: u8,
    /// Its distribution's family, as [`ImageView::os_family`]; none from
    /// older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_family: Option<String>,
    /// The SSH key types its sshd takes beside [`SSH_PUBLIC_KEY_TYPES`], of
    /// [`IMAGE_SSH_PUBLIC_KEY_TYPES`]; none from older backends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_ssh_key_types: Vec<String>,
}

impl From<&StockImage> for ContainerImageView {
    fn from(image: &StockImage) -> Self {
        Self {
            slug: image.slug.clone(),
            display_name: image.display_name.clone(),
            reference: image.reference.clone(),
            init_system: image.init_system,
            runtime: ContainerRuntime::from_stock_init(image.init_system),
            minimum_memory_bytes: image.minimum_memory_bytes,
            minimum_disk_bytes: if image.init_system == StockImageInit::Rc {
                Some(image.minimum_disk_bytes.unwrap_or_default().max(2 << 30))
            } else {
                image.minimum_disk_bytes
            },
            x86_64_level: image.x86_64_level,
            os_family: image.os_family.clone(),
            extra_ssh_key_types: image.extra_ssh_key_types.clone(),
        }
    }
}

/// The end of what a container instance's container wrote (its own output,
/// not the instance's serial console), as its host last sent it
/// (`GetInstanceLogs`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ContainerLogView {
    /// What the container wrote since it was last started, by the platform
    /// or by its restart policy, at most its last 64 KiB, as text: bytes
    /// that are not UTF-8 read as U+FFFD. Empty before its host has sent
    /// any.
    pub tail: String,
    /// Whether older output precedes `tail`.
    pub truncated: bool,
    /// The end of what it wrote before its last start: the output that
    /// made it exit. Absent before its host has sent one.
    #[serde(default)]
    pub previous: Option<ContainerPreviousLogView>,
    /// When its host last sent it; null before it has.
    #[serde(default)]
    pub reported_at: Option<DateTime<Utc>>,
}

/// The end of what a container wrote before its last start.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ContainerPreviousLogView {
    pub tail: String,
    pub truncated: bool,
}

/// An instance's SLA: the uptime target and the multiple of the base price
/// its downtime is credited at.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceSlaView {
    pub target_basis_points: u32,
    pub credit_multiplier: u32,
}

impl InstanceView {
    /// The name the renter sees the instance by: its [`Self::name`], or
    /// its hostname where an older backend sent no name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            &self.hostname
        } else {
            &self.name
        }
    }

    /// The SSH key types a reset of its access installs beside
    /// [`SSH_PUBLIC_KEY_TYPES`], as its image names them.
    #[must_use]
    pub fn access_reset_key_types(&self) -> &[String] {
        self.image
            .as_ref()
            .map_or(&[], |image| image.extra_ssh_key_types.as_slice())
    }
}

/// The hardware an instance runs on, as its host's offering shows it:
/// the CPU, the memory modules and `PCIe` devices, the root disk's
/// storage and RAID, and the CPU's benchmark scaled to the instance.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceHardwareView {
    pub instance_id: Uuid,
    /// Whether the catalog lists the instance's offering now, so another instance like it can be
    /// rented (`/offerings/{offering_id}`): to the account, a private host's too when its provider
    /// allows it.
    #[serde(default)]
    pub offering_listed: bool,
    pub cpu_model: String,
    #[serde(default)]
    pub cpu_benchmark: Option<CpuBenchmarkView>,
    pub hardware: crate::hypervisor::HardwareDetails,
    /// Absent where the host's root pool is not known.
    #[serde(default)]
    pub root_storage_backend: Option<StorageBackend>,
    #[serde(default)]
    pub software_raid_levels: Vec<String>,
    #[serde(default)]
    pub hardware_raid_levels: Vec<String>,
    #[serde(default)]
    pub storage_devices: Vec<StorageDeviceInventory>,
    /// The host's drives behind its RAID controller, where the root pool is
    /// on an array. Empty otherwise, and from older backends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raid_drives: Vec<RaidDriveView>,
    /// Whether the host's memory corrects errors. False where it does not,
    /// and from older backends.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub memory_ecc: bool,
    /// Per-instance root-disk I/O limits when the root pool and host thread
    /// limit are known. Absent from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_limits: Option<crate::hypervisor::InstanceIoLimits>,
    /// The host, whose network tests `/hosts/{host_id}/network` lists, and
    /// its best current readings; absent without a current result.
    #[serde(default)]
    pub host_id: Option<Uuid>,
    #[serde(default)]
    pub network: Option<NetworkTestSummaryView>,
}

/// cloud-init's result for the latest boot of an instance's guest, as the
/// guest wrote it to its serial console.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct GuestInitializationView {
    pub status: GuestInitializationStatus,
    /// cloud-init's errors, then its recoverable errors, each behind its
    /// level (`error: `, `warning: `, `deprecated: `), briefly: at most 20
    /// of at most 300 characters.
    pub messages: Vec<String>,
    /// When the backend received the result.
    pub reported_at: DateTime<Utc>,
}

/// How long the view waits for an access-reset report after the recorded
/// boot, or after successful job completion when no boot was recorded.
/// A failed or cancelled job without a recorded boot uses its request time.
pub const ACCESS_RESET_REPORT_WAIT_SECONDS: i64 = 10 * 60;

/// The latest reset of an instance's SSH access (`ResetInstanceAccess`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AccessResetView {
    pub job_id: Uuid,
    pub requested_at: DateTime<Utc>,
    /// Whether the reset stops the guest's firewall for its boot.
    pub firewall: bool,
    pub state: AccessResetState,
    /// The recorded guest boot time, when the host provided one.
    #[serde(default)]
    pub booted_at: Option<DateTime<Utc>>,
    /// What each part of the reset did, as the guest reported it; absent
    /// until it has.
    #[serde(default)]
    pub steps: Option<AccessResetSteps>,
    /// When the backend received the guest's report.
    #[serde(default)]
    pub reported_at: Option<DateTime<Utc>>,
}

/// Where an access reset is.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessResetState {
    /// The request is still in progress or within the report wait period.
    Pending,
    /// The guest reported what the reset did.
    Reported,
    /// No guest report arrived within [`ACCESS_RESET_REPORT_WAIT_SECONDS`]
    /// of the recorded boot, successful job completion, or request time for
    /// a failed or cancelled job without a boot timestamp.
    NotReached,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// What each part of an access reset did in the guest: `ok`, `failed: `
/// and why, or `skipped: ` and why, each at most 300 characters. A part
/// the guest did not report is absent; a report the backend could not read
/// says so ([`Self::unreadable`]).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct AccessResetSteps {
    /// The guest's report did not read as the reset's part writes it, so
    /// what each part did is not known. Absent from one that read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
    /// The keys appended to root's `authorized_keys`.
    #[serde(default)]
    pub keys: Option<String>,
    /// sshd's drop-in, its `Include`, and its restart.
    #[serde(default)]
    pub sshd: Option<String>,
    /// The seed's network data applied again.
    #[serde(default)]
    pub network: Option<String>,
    /// The guest's firewall stopped for the boot.
    #[serde(default)]
    pub firewall: Option<String>,
    /// What `sshd -t` said of the configuration.
    #[serde(default)]
    pub sshd_test: Option<String>,
}

/// The most of an instance's serial console output one read returns.
pub const MAXIMUM_CONSOLE_LOG_BYTES: usize = crate::hypervisor::MAXIMUM_CONSOLE_TAIL_BYTES;

/// The sessions of an instance's serial console its renter opened over SSH, the newest first, at
/// most [`MAXIMUM_LISTED_CONSOLE_SESSIONS`] of the last 90 days.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct InstanceConsoleSessionsView {
    pub instance_id: Uuid,
    pub sessions: Vec<InstanceConsoleSessionView>,
}

/// The most console sessions an instance's read lists.
pub const MAXIMUM_LISTED_CONSOLE_SESSIONS: usize = 50;

/// One session of an instance's serial console: who opened it from where,
/// with which key, and when and why it ended. No console byte.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct InstanceConsoleSessionView {
    pub session_id: Uuid,
    pub started_at: DateTime<Utc>,
    /// Null while the session is open.
    pub ended_at: Option<DateTime<Utc>>,
    /// The address the session's connection came from.
    pub source_address: String,
    /// The SHA256 fingerprint of the key it authenticated with, as
    /// `ssh-keygen -l` shows it.
    pub key_fingerprint: String,
    /// Why it ended, such as `disconnected`, `idle` or `taken_over`; null
    /// while it is open.
    pub end_reason: Option<String>,
}

/// The end of what an instance's guest wrote to its serial console, as its
/// host last sent it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct InstanceConsoleLogView {
    pub instance_id: Uuid,
    /// The instance's hostname, which names it to an operator reading it.
    #[serde(default)]
    pub hostname: String,
    /// The renter's tags of the instance ([`InstanceView::tags`]), which
    /// an operator reading it sees too. Empty from older backends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// The output since the platform last started the guest, or all of it
    /// before the host noted such a start, as the guest wrote it, terminal
    /// escape sequences and all, as text: bytes that are not UTF-8 read as
    /// U+FFFD. Empty before the host has sent any.
    pub output: String,
    /// Whether older output of that boot, or of the log, precedes
    /// `output`: on the host, or beyond the bytes asked for.
    pub truncated: bool,
    /// When the host last sent the output; null before it has.
    pub updated_at: Option<DateTime<Utc>>,
    /// The end of what the guest wrote before the platform last started it
    /// anew, by a reset, a reboot, a stop and start, an upgrade, a
    /// reinstall or a restore, which the new boot's output would otherwise
    /// push out: a kernel panic that led to a reset, say. Null when the
    /// host has sent none.
    pub previous_boot: Option<PreviousBootConsoleView>,
}

/// The end of what an instance's guest wrote to its serial console before
/// the platform last started it anew.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PreviousBootConsoleView {
    /// As the view's `output`, at most the last bytes asked for.
    pub output: String,
    /// Whether older output of that boot, or of the log, precedes
    /// `output`: on the host, or beyond the bytes asked for.
    pub truncated: bool,
}

/// The line between the end of the boot before the platform last started
/// an instance's guest anew and the output since, where both are shown.
pub const CONSOLE_RESTART_LINE: &str = "--- the platform started the instance again here ---";

/// A console log for reading, as [`readable_console_output`] has each part,
/// without line breaks at its end: the end of the boot before the platform
/// last started the guest anew, when there is one, and
/// [`CONSOLE_RESTART_LINE`] before the output since.
#[must_use]
pub fn readable_console_log(console: &InstanceConsoleLogView) -> String {
    let output = readable_console_output(&console.output);
    let output = output.trim_end_matches('\n');
    match &console.previous_boot {
        Some(previous) => format!(
            "{}\n{CONSOLE_RESTART_LINE}\n{output}",
            readable_console_output(&previous.output).trim_end_matches('\n')
        ),
        None => output.to_owned(),
    }
}

/// Console output for reading: escape sequences, which color or move the
/// cursor on a terminal, and carriage returns are left out, and so is every
/// other control character but tabs and line breaks. A guest's output can
/// then neither restyle nor rewrite a terminal or page that shows it.
#[must_use]
pub fn readable_console_output(output: &str) -> String {
    let mut readable = String::with_capacity(output.len());
    let mut characters = output.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\n' | '\t' => readable.push(character),
            '\u{1b}' => match characters.next() {
                // A control sequence ends with a byte from @ to ~.
                Some('[') => {
                    for next in characters.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                // An operating system command or a string ends with BEL or
                // with ESC \.
                Some(']' | 'P' | '^' | '_' | 'X') => {
                    while let Some(next) = characters.next() {
                        if next == '\u{7}' {
                            break;
                        }
                        if next == '\u{1b}' {
                            characters.next_if_eq(&'\\');
                            break;
                        }
                    }
                }
                // Another escape ends with its first character from 0 to ~,
                // after any from space to /, as ESC ( B does.
                Some(' '..='/') => {
                    for next in characters.by_ref() {
                        if !(' '..='/').contains(&next) {
                            break;
                        }
                    }
                }
                _ => {}
            },
            character if character.is_control() => {}
            character => readable.push(character),
        }
    }
    readable
}

/// A job running on an instance, as the instance lists it; read the job for
/// its steps and events.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceActiveJobView {
    pub job_id: Uuid,
    pub kind: JobKind,
    pub state: JobState,
    pub current_step_key: Option<String>,
    pub progress_permyriad: u16,
    pub backup_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    /// Why the job waits in its host's queue, while it does, as
    /// [`JobView::waiting`]. Absent from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting: Option<String>,
}

/// An in-place restore of a backup that succeeded.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceRestoreView {
    pub backup_id: Uuid,
    pub job_id: Uuid,
    pub completed_at: DateTime<Utc>,
}

/// What a home instance's hosted gateway counted over the last hour and
/// the last day. For information only: billing counts just what the gateway
/// sends, into the tunnel toward the instance and out on its behalf, so
/// traffic the gateway dropped or could not deliver is never billed.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GatewayTrafficView {
    pub instance_id: Uuid,
    /// End of the newest gateway reading with statistics; null before the
    /// first.
    pub observed_until: Option<DateTime<Utc>>,
    pub last_hour: GatewayTrafficWindowView,
    pub last_day: GatewayTrafficWindowView,
}

/// Readings that ended within one window, summed.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GatewayTrafficWindowView {
    pub window_started_at: DateTime<Utc>,
    pub window_ended_at: DateTime<Utc>,
    /// From the internet to the instance's public address.
    pub inbound: GatewayTrafficDirectionView,
    /// From the instance toward the internet.
    pub outbound: GatewayTrafficDirectionView,
    /// Inbound packets the gateway sent into the tunnel that `WireGuard`
    /// discarded, as it does while the tunnel is down; bytes are not counted.
    pub inbound_tunnel_discarded_packets: u64,
}

/// One direction: what reached the gateway, what it passed on (into the
/// tunnel inbound, out to the internet outbound), and what its firewall
/// dropped. Anything else that arrived was lost on the way.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct GatewayTrafficDirectionView {
    pub arrived_bytes: u64,
    pub arrived_packets: u64,
    pub delivered_bytes: u64,
    pub delivered_packets: u64,
    pub dropped_bytes: u64,
    pub dropped_packets: u64,
}

/// The most Shared 1x vCPUs a compute price may be given for.
pub const MAXIMUM_COMPUTE_VCPUS: u32 = 16_777_216;

/// A host's compute earnings, kept exact as a fraction: `microusd_per_month`
/// earned per 30-day month for `vcpus` Shared 1x vCPUs, so one vCPU earns
/// `microusd_per_month / vcpus`. `vcpus` is 1 for a price per vCPU, or the
/// host's saleable vCPUs when a whole-host total was published. A size of
/// `v` vCPUs earns its share of it, which does not change when the host's
/// capacity grows.
///
/// Answers carry it, so it reads fields it does not know; a request gives
/// it as [`ComputeEarningsInput`].
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ComputeEarnings {
    pub microusd_per_month: u64,
    pub vcpus: u32,
}

/// [`ComputeEarnings`] as a provider gives them in [`HostPricingInput`],
/// which refuses a field it does not know.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ComputeEarningsInput {
    pub microusd_per_month: u64,
    pub vcpus: u32,
}

impl From<ComputeEarningsInput> for ComputeEarnings {
    fn from(input: ComputeEarningsInput) -> Self {
        Self {
            microusd_per_month: input.microusd_per_month,
            vcpus: input.vcpus,
        }
    }
}

impl From<ComputeEarnings> for ComputeEarningsInput {
    fn from(earnings: ComputeEarnings) -> Self {
        Self {
            microusd_per_month: earnings.microusd_per_month,
            vcpus: earnings.vcpus,
        }
    }
}

/// What a provider earns from a host's rentals: every amount is the
/// provider's own, what reaches its balance. Renters pay more; the backend
/// works their prices out and the provider never sees them.
///
/// Only answers carry it ([`HostPricingInput`] is what a provider sends),
/// so it accepts fields it does not know: a client keeps reading the
/// answers of a backend that adds one. The compute earnings as kept are
/// beside it, in [`HostPricingView::compute_earnings`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostPricingValues {
    /// Previously earned per rental and 30-day month, whatever its size. Providers no
    /// longer set it, and it is 0 (the fixed price per instance is the platform's).
    /// Still answered for older clients.
    #[serde(default)]
    pub fixed_instance_earnings_microusd_per_month: u64,
    /// Earned per 30-day month for the whole host's compute at its saleable
    /// vCPUs now: derived from the compute earnings as kept, `N × C / D`
    /// rounded down to a micro-USD, so it grows with the host's capacity.
    /// Each rental earns its size's share.
    pub base_host_earnings_microusd_per_month: u64,
    /// Earned per TB of a rental's traffic, in and out; 0 on a home host,
    /// whose renters pay their gateway for traffic.
    pub network_earnings_microusd_per_tib: u64,
    pub sla_target_basis_points: u32,
    /// Earned per rental and 30-day month for a cloud rental's address;
    /// 0 on a home host. Absent from older responses; omitted while 0 for
    /// compatibility with clients that reject unknown fields here.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub address_earnings_microusd_per_month: u64,
}

/// What a provider asks to earn on a host. The compute earnings come in one
/// of two forms, exactly one of them: `compute_earnings`, kept as given
/// (`vcpus` 1 for a price per vCPU), or
/// `base_host_earnings_microusd_per_month`, a total for the whole host,
/// which is kept with the host's saleable vCPUs at publication.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostPricingInput {
    /// Providers no longer set it: the fixed price per instance is the platform's. Left out, or 0
    /// from a client of before, it is taken; any other value is refused, so no provider believes it
    /// set a price it did not. Decoded for clients of before, and to go.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub fixed_instance_earnings_microusd_per_month: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_earnings: Option<ComputeEarningsInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_host_earnings_microusd_per_month: Option<u64>,
    /// Earned per TB of a rental's traffic, in and out; 0 on a home host.
    pub network_earnings_microusd_per_tib: u64,
    pub sla_target_basis_points: u32,
    /// Earned per rental and 30-day month for a cloud rental's address of
    /// its own; 0 on a home host. Left out, the host's address earnings
    /// stay as they are: a client built before them, which sends none,
    /// changes no address price, and a backend that does not know them
    /// still takes a request without them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_earnings_microusd_per_month: Option<u64>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// The compute earnings of a [`HostPricingInput`], in the form it gives
/// them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComputeEarningsForm {
    /// Earned for a number of vCPUs, kept as given.
    ForVcpus(ComputeEarnings),
    /// The whole host's total, for its saleable vCPUs at publication.
    WholeHost(u64),
}

impl HostPricingInput {
    /// The compute earnings the input gives, or why it gives none: neither
    /// form or both, or earnings for no vCPU or more than
    /// [`MAXIMUM_COMPUTE_VCPUS`].
    ///
    /// # Errors
    ///
    /// What is wrong with the input, in words for the provider.
    pub const fn compute(&self) -> Result<ComputeEarningsForm, &'static str> {
        compute_form(
            self.compute_earnings,
            self.base_host_earnings_microusd_per_month,
        )
    }
}

/// The compute earnings of one of the two forms, or why they are none.
const fn compute_form(
    compute_earnings: Option<ComputeEarningsInput>,
    base_host_earnings_microusd_per_month: Option<u64>,
) -> Result<ComputeEarningsForm, &'static str> {
    match (compute_earnings, base_host_earnings_microusd_per_month) {
        (Some(_), Some(_)) => {
            Err("give compute_earnings or base_host_earnings_microusd_per_month, not both")
        }
        (None, None) => Err(
            "give the compute earnings: compute_earnings (per vCPU) or base_host_earnings_microusd_per_month (for the whole host)",
        ),
        (Some(earnings), None) => {
            if earnings.vcpus == 0 || earnings.vcpus > MAXIMUM_COMPUTE_VCPUS {
                Err("compute_earnings.vcpus must be 1 to 16777216")
            } else {
                Ok(ComputeEarningsForm::ForVcpus(ComputeEarnings {
                    microusd_per_month: earnings.microusd_per_month,
                    vcpus: earnings.vcpus,
                }))
            }
        }
        (None, Some(total)) => Ok(ComputeEarningsForm::WholeHost(total)),
    }
}

/// A host's terms (item 257): what it earns per TB of a rental's
/// traffic (0 on a home host), its SLA target and, left out to keep
/// them, its address earnings (0 on a home host). They reach every
/// rental of the host.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostTermsInput {
    pub network_earnings_microusd_per_tib: u64,
    pub sla_target_basis_points: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_earnings_microusd_per_month: Option<u64>,
}

/// One capacity profile's compute earnings (item 257), named by its
/// root pool, in one of the two forms of [`HostPricingInput`]. They
/// reach that profile's rentals alone.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileComputeInput {
    pub root_pool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_earnings: Option<ComputeEarningsInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_host_earnings_microusd_per_month: Option<u64>,
}

impl ProfileComputeInput {
    /// The compute earnings the input gives, by the rules of
    /// [`HostPricingInput::compute`].
    ///
    /// # Errors
    ///
    /// What is wrong with the input, in words for the provider.
    pub const fn compute(&self) -> Result<ComputeEarningsForm, &'static str> {
        compute_form(
            self.compute_earnings,
            self.base_host_earnings_microusd_per_month,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateHostPricingRequest {
    /// Zero creates the first prices; subsequent updates compare revisions.
    pub expected_revision: u64,
    /// The terms and one profile's compute together, as clients of
    /// before item 257 send them: taken only on a host with at most one
    /// capacity profile. Give `terms` and `compute` instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<HostPricingInput>,
    /// The host's terms, published apart (item 257).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<HostTermsInput>,
    /// Capacity profiles' compute earnings, each published apart (item 257).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compute: Vec<ProfileComputeInput>,
    pub change_reason: String,
}

/// A capacity profile's compute earnings in a host's pricing (item
/// 257): its root pool, whether it is the primary, and what it earns,
/// none while its provider has published none, when its sizes are not
/// listed.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CapacityProfilePricingView {
    pub root_pool: String,
    pub primary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_earnings: Option<ComputeEarnings>,
    /// The whole host's compute at these earnings and its saleable
    /// vCPUs now, as [`HostPricingValues::base_host_earnings_microusd_per_month`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_host_earnings_microusd_per_month: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_instances_effective_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostPricingView {
    pub host_id: Uuid,
    pub revision: u64,
    pub values: HostPricingValues,
    /// When the provider last published the values.
    pub published_at: DateTime<Utc>,
    /// When the rentals that existed then earn them.
    pub existing_instances_effective_at: DateTime<Utc>,
    /// The compute earnings as published: per vCPU (`vcpus` 1), or the
    /// whole host's total for its saleable vCPUs then. None in older responses,
    /// whose `values` give only the whole-host total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_earnings: Option<ComputeEarnings>,
    /// The host's saleable vCPUs now: its CPU limit per NUMA node times its
    /// allowed NUMA nodes. None as `compute_earnings`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saleable_vcpus: Option<u32>,
    /// Each live capacity profile's compute earnings, the first first
    /// (item 257); empty for a host with none yet, and in a host list.
    /// `values` and `compute_earnings` stay the terms with the primary's
    /// compute, for clients of before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capacity_profiles: Vec<CapacityProfilePricingView>,
    /// When the host's terms were last published, and when the rentals of
    /// then take them (item 257); none in a host list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_published_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_effective_at: Option<DateTime<Utc>>,
}

/// What one rental earns its provider at the prices in effect, as the
/// provider's rental list (`GET /v1/provider/hosts/{host_id}/instances`)
/// carries it in each item's `earnings`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RentalEarningsView {
    /// Earned per 30-day month while its host is up, whatever the guest's
    /// power state.
    pub base_microusd_per_month: u64,
    /// Earned per 30-day month at full CPU use; between the two in
    /// proportion to the CPU it uses.
    pub full_utilization_microusd_per_month: u64,
    /// Earned per TB of its traffic, in and out; 0 on a home host.
    pub network_microusd_per_tib: u64,
    /// Earned per 30-day month for its address of its own (a cloud
    /// rental's). Absent from older backends.
    #[serde(default)]
    pub address_microusd_per_month: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstancePrices {
    pub base_price_microusd_per_month: u64,
    pub full_utilization_price_microusd_per_month: u64,
    pub provider_network_microusd_per_tib: u64,
    pub gateway_network_microusd_per_tib: u64,
    pub gateway_base_microusd_per_month: u64,
    /// The monthly price of a cloud rental's address. Absent from older
    /// backends.
    #[serde(default)]
    pub address_microusd_per_month: u64,
    /// Of the base price and the price at full CPU, the platform's fixed price per instance; the
    /// rest is the provider's. Absent from older backends, and left out while 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub platform_fixed_price_microusd_per_month: u64,
    /// Of the base and full prices, the platform's cloud bandwidth surcharge.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cloud_bandwidth_microusd_per_month: u64,
    /// The factor, in basis points, `provider_network_microusd_per_tib` carries: a cloud VM's with
    /// a shared IP pays its host's published rate times it, rounded up. Absent from older backends,
    /// and left out while 10 000 (the rate as published).
    #[serde(
        default = "default_shared_ip_traffic_multiplier",
        skip_serializing_if = "is_one_multiplier"
    )]
    pub shared_ip_traffic_multiplier_basis_points: u32,
}

impl InstancePrices {
    /// The host's published traffic rate in `provider_network_microusd_per_tib`,
    /// which carries [`Self::shared_ip_traffic_multiplier_basis_points`]:
    /// the rate `r` whose `ceil(r × factor / 10 000)` it is. A factor of at
    /// least 1 maps every rate to a different one, so it is found exactly
    /// as `floor(rate × 10 000 / factor)`.
    #[must_use]
    pub fn published_network_microusd_per_tib(&self) -> u64 {
        let factor = u128::from(self.shared_ip_traffic_multiplier_basis_points);
        if factor <= u128::from(SHARED_IP_TRAFFIC_MULTIPLIER_ONE) {
            return self.provider_network_microusd_per_tib;
        }
        u64::try_from(
            u128::from(self.provider_network_microusd_per_tib)
                * u128::from(SHARED_IP_TRAFFIC_MULTIPLIER_ONE)
                / factor,
        )
        .unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PendingPriceChange {
    pub publication_id: Uuid,
    pub announced_at: DateTime<Utc>,
    pub effective_at: DateTime<Utc>,
    pub component: String,
    pub prices: InstancePrices,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstancePricingView {
    pub current: InstancePrices,
    pub pending: Vec<PendingPriceChange>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceProviderTerminationView {
    pub notice_id: Uuid,
    pub notice_created_at: DateTime<Utc>,
    pub deadline: DateTime<Utc>,
    pub state: ProviderTerminationState,
    pub deletion_job_id: Option<Uuid>,
    pub last_error: Option<String>,
    pub reason: Option<String>,
    pub emergency: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UserNotificationView {
    pub notification_id: Uuid,
    pub kind: String,
    pub title: String,
    pub message: String,
    pub instance_id: Option<Uuid>,
    /// The VPN connection the notice is about; none from a backend of
    /// before, and absent where there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_connection_id: Option<Uuid>,
    pub host_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub read_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetNotificationReadRequest {
    pub read: bool,
}

/// Marking every notification read: each one created up to `read_through`
/// counts as read from then, unless it is marked unread by itself later.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NotificationsReadView {
    pub read_through: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderTerminationState {
    Scheduled,
    DeletionQueued,
    Completed,
    ActionRequired,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JobAccepted {
    pub job_id: Uuid,
    pub resource_id: Uuid,
    pub status_url: String,
    /// A delayed deletion's time (`DeleteInstance` of an instance old
    /// enough for a delay, item 267): the instance is turned off now and
    /// deleted then, unless it is turned on or kept before. The job is the
    /// stop's. Absent for every other answer, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_at: Option<DateTime<Utc>>,
    /// The disk a new instance's guest gets, when it is smaller than the one
    /// it is copied from (`CreateInstance` from an instance or a backup, and
    /// `MoveInstance`): the copy is shrunk to it. Absent for every other
    /// answer, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shrinks_disk_to_bytes: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JobView {
    pub job_id: Uuid,
    pub kind: JobKind,
    pub state: JobState,
    pub resource_id: Uuid,
    pub progress_permyriad: u16,
    pub current_step_key: Option<String>,
    /// The progress of the step `current_step_key` names. Job progress is
    /// the mean of every step's, except that a step moving a whole disk, a
    /// backup's upload or a restore's writing, makes nine tenths of it.
    #[serde(default)]
    pub current_step_progress_permyriad: Option<u16>,
    /// The renter-visible results of each step, by step key.
    pub result: serde_json::Value,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub steps: Vec<JobStepView>,
    pub events: Vec<JobEventView>,
    /// Why the backup or restore waits in its host's queue, such as
    /// `waiting for the host's backup disk, which works on one backup or
    /// restore at a time; 1 ahead`. Absent when not waiting, for other jobs,
    /// and from older responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum JobKind {
    CreateInstance,
    SetPowerState,
    DeleteInstance,
    CreateBackup,
    RestoreBackup,
    DeleteBackup,
    ReinstallInstance,
    /// The renter gave the instance a larger size of its host.
    UpgradeInstance,
    RotateGatewayKeys,
    /// The operator moved a home rental to another hosted gateway.
    MoveGatewayLease,
    VpnMoveGatewayLease,
    /// The platform changed an instance's bandwidth limit on its host (a
    /// cloud instance's, or a home instance's, which its gateway limits to
    /// the same rate), after a change of the limits, of its size or of its
    /// host's agent. Older releases read it as [`Self::Unknown`].
    TuneBandwidth,
    /// The renter moved a container instance to another image on its own
    /// root disk. Older releases read it as [`Self::Unknown`].
    RedeployContainerInstance,
    /// The renter reset a VM's SSH access through cloud-init. Older releases read it as
    /// [`Self::Unknown`].
    ResetInstanceAccess,
    /// The renter booted a VM into the platform's rescue system. Older releases read it as
    /// [`Self::Unknown`].
    RescueInstance,
    /// A VM's rescue ended: by the renter, by its stop or reset, or by a stop of the platform's.
    /// Older releases read it as [`Self::Unknown`].
    EndInstanceRescue,
    /// The renter changed a cloud instance between its Shared IP and a Dedicated IP. Older
    /// releases read it as [`Self::Unknown`].
    ChangeCloudAddress,
    /// An instance's guest was given its public IPv6, another one or none: the renter added IPv6,
    /// or the platform followed a change of it. Older releases read it as [`Self::Unknown`].
    ReapplyGuestIpv6,
    /// The renter moved an instance to another host of its LAN mesh (item
    /// 295b): the job of the new instance that takes over its address.
    /// Older releases read it as [`Self::Unknown`].
    MoveInstance,
    /// The renter took a snapshot of an instance's root disk (item 298 of the platform). Older
    /// releases read it as [`Self::Unknown`].
    InstanceSnapshotCreate,
    /// The renter reset an instance to a snapshot. Older releases read it as [`Self::Unknown`].
    InstanceSnapshotReset,
    /// The renter deleted a snapshot. Older releases read it as [`Self::Unknown`].
    InstanceSnapshotDelete,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// What the account job list keeps: jobs in one state, or `active` ones,
/// pending or running.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum JobStateFilter {
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Active,
}

/// One job of the account job list; its steps, events and results are read
/// with the job itself.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JobSummaryView {
    pub job_id: Uuid,
    pub kind: JobKind,
    pub state: JobState,
    /// As in [`JobView`]: the created instance for `create_instance`, else
    /// the backup when the job has one, else the instance.
    pub resource_id: Uuid,
    pub instance_id: Option<Uuid>,
    pub backup_id: Option<Uuid>,
    pub progress_permyriad: u16,
    pub current_step_key: Option<String>,
    pub current_step_progress_permyriad: Option<u16>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    /// Of a snapshot's job (`instance_snapshot_create`, `_reset`, `_delete`,
    /// item 298 of the platform), the snapshot's name. Absent for other
    /// jobs and from older responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_name: Option<String>,
}

/// A page of the account job list, newest first.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JobPage {
    pub items: Vec<JobSummaryView>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JobStepView {
    pub step_id: Uuid,
    pub step_key: String,
    pub state: JobStepState,
    pub attempt: u32,
    pub maximum_attempts: u32,
    pub progress_permyriad: u16,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStepState {
    Pending,
    Leased,
    Running,
    Succeeded,
    Failed,
    RetryWait,
    Cancelled,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JobEventView {
    pub event_id: u64,
    pub step_id: Option<Uuid>,
    /// The key of the step `step_id` names, as `steps` lists it.
    #[serde(default)]
    pub step_key: Option<String>,
    pub attempt: Option<u32>,
    pub state: Option<String>,
    pub progress_permyriad: Option<u16>,
    pub message: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceState {
    PendingPayment,
    Provisioning,
    Running,
    Stopped,
    /// Halted with its memory kept on its host; a start resumes it.
    Paused,
    Deleting,
    Deleted,
    Failed,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountBalanceView {
    /// Deposited spending credit available for new charges; never payable out.
    pub available_microusd: i64,
    /// Spending credit held for rentals and authorized operations.
    pub reserved_microusd: i64,
    /// Available plus reserved spending credit, excluding provider earnings.
    pub total_microusd: i64,
    /// Provider earnings after platform fees, including holds and payouts in flight.
    /// Can be negative after an SLA settlement; excludes all deposited funds.
    #[serde(default)]
    pub provider_earnings_microusd: i64,
    /// Released earnings waiting for their conversion to MMX: normally 0,
    /// since earnings convert to MMX once their hold ends.
    #[serde(default)]
    pub available_payout_microusd: i64,
    /// The MMX a payout can take now, in atomic units (1 MMX is 1,000,000).
    /// Absent from older backends.
    #[serde(default)]
    pub available_payout_mmx_atomic: u64,
    pub funding_status: Option<AccountFundingView>,
    /// SLA credit, per provider whose outage earned it. It pays only that
    /// provider's charges, is never withdrawn, and is not part of the total.
    pub provider_credits: Vec<AccountProviderCreditView>,
    /// The account's trial, if it began as one. Its credit is not part of
    /// the total either. Absent from older backends.
    #[serde(default)]
    pub trial: Option<AccountTrialView>,
    /// What the account's services will cost in the coming 30 days at their current use: in the
    /// API's answer; absent from older backends, and from the website's top bar read, which does
    /// not work it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<AccountProjectionView>,
    /// The account's protected balance: what a new rental, upgrade, backup or restore leaves of the
    /// available balance and a live trial's credit, kept for the instances already running. The
    /// account's own choice, never below the platform's minimum, or the platform's default. Absent
    /// from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_balance_microusd: Option<u64>,
    /// Whether the account chose its protected balance; false while it
    /// follows the platform's default. Absent from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_balance_chosen: Option<bool>,
}

/// The most an account's protected balance may be: $10,000.
pub const MAXIMUM_PROTECTED_BALANCE_MICROUSD: u64 = 10_000_000_000;

/// Set the account's protected balance (`SetProtectedBalance`): a value
/// between the platform's minimum and [`MAXIMUM_PROTECTED_BALANCE_MICROUSD`],
/// or none to follow the platform's default again.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetProtectedBalanceRequest {
    /// Required on the wire: a missing field is refused, `null` is the
    /// default.
    #[serde(deserialize_with = "Option::deserialize")]
    pub protected_balance_microusd: Option<u64>,
}

/// The account's protected balance and its bounds.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ProtectedBalanceView {
    /// The protected balance in effect: the account's choice, never below
    /// the minimum, or the default.
    pub protected_balance_microusd: u64,
    /// Whether the account chose it; false while it follows the default.
    pub chosen: bool,
    /// The platform's default, which an account that did not choose follows.
    pub default_microusd: u64,
    /// The least it may be.
    pub minimum_microusd: u64,
    /// The most it may be.
    pub maximum_microusd: u64,
}

/// The account's monthly projection, by type of service: each row is the sum of its services'
/// projections ([`InstanceProjectionView`] for each instance, and each backup's), so an instance's
/// page and the billing page agree. A service's projection is its average daily charge over the
/// days it existed in the past 30 days (the current day included), times 30: a service started 3
/// days ago counts as if it had run 30 days at the rate of those 3. One with less than a day and no
/// charge yet counts its current monthly price; a backup counts its storage price, up to its expiry
/// when that is sooner, and an instance up to its billing's end (a host retirement's deadline).
/// Only recurring charges count (usage, network usage, gateway and address charges, backup
/// storage), and only services that have not ended (no deleted or failed instance, none whose
/// billing ended, no deleted backup).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AccountProjectionView {
    /// The instances' usage charges including CPU extra but without traffic,
    /// and their gateways' and addresses' monthly charges.
    pub instances_base_microusd: u64,
    /// CPU extra already included in `instances_base_microusd`; None when
    /// an older backend has not supplied the split.
    #[serde(default)]
    pub instances_cpu_microusd: Option<u64>,
    /// The instances' traffic: the provider's and the gateway's.
    pub traffic_microusd: u64,
    /// The storage of the backups kept on hosts.
    pub local_backups_microusd: u64,
    /// The storage of the backups GhostRack hosts.
    pub hosted_backups_microusd: u64,
    /// The VPN connections' gateways and tracked connections at their
    /// prices now, and their traffic of the past 30 days (backlog 161b);
    /// None from an older backend.
    #[serde(default)]
    pub vpn_microusd: Option<u64>,
    /// The rows together.
    pub total_microusd: u64,
    /// How many whole days the available balance lasts at the total's
    /// daily rate when that is less than 30, with a live trial's credit
    /// paying first until it runs out or expires and each SLA credit
    /// paying its provider's services until it runs out; None when it
    /// lasts the 30 days, and while `funding_status` is open, which says
    /// when the balance runs out.
    #[serde(default)]
    pub days_balance_lasts: Option<u32>,
}

/// One instance's monthly projection, worked out as each service's is for
/// [`AccountProjectionView`]: its base charge, its traffic, and the storage of its local and hosted
/// backups. A deleted or failed instance has no base or traffic; its backups that are kept still
/// count.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceProjectionView {
    /// Its usage charges including CPU extra but without traffic, and its
    /// gateway's and address's monthly charges.
    pub base_microusd: u64,
    /// CPU extra already included in `base_microusd`; None when an older
    /// backend has not supplied the split.
    #[serde(default)]
    pub cpu_microusd: Option<u64>,
    /// Its traffic: the provider's, the gateway's and the host mesh's.
    pub traffic_microusd: u64,
    pub local_backups_microusd: u64,
    pub hosted_backups_microusd: u64,
    /// The four together.
    pub total_microusd: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountProviderCreditView {
    pub provider_id: Uuid,
    pub provider_display_name: String,
    /// The provider's account alias, shown beside a name it chose (item
    /// 82); empty from older backends.
    #[serde(default)]
    pub provider_alias: String,
    pub balance_microusd: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountFundingState {
    Warning,
    Stopping,
    BackingUp,
    Pruning,
    DeletingInstances,
    BackupRetention,
    DeletingBackups,
    ActionRequired,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// What a funding cleanup deletes.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountFundingScope {
    /// The account's instances, VPN connections and backups.
    #[default]
    Account,
    /// Only those the account's trial credit does not pay for.
    CashOnly,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountFundingView {
    pub state: AccountFundingState,
    /// What the cleanup deletes. Absent from older backends, whose cleanups
    /// are of the whole account.
    #[serde(default)]
    pub scope: AccountFundingScope,
    pub warning_started_at: DateTime<Utc>,
    pub projected_exhaustion_at: Option<DateTime<Utc>>,
    /// When the available balance runs out for what the trial credit does
    /// not pay for, while there is credit left for the rest. Absent from
    /// older backends.
    #[serde(default)]
    pub projected_cash_only_exhaustion_at: Option<DateTime<Utc>>,
    pub projected_daily_burn_microusd: u64,
    pub exhausted_at: Option<DateTime<Utc>>,
    pub cleanup_started_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

/// A provider's earnings. Every amount is the provider's own: what its
/// rentals earned it, and what a payout pays it. Earnings are in USD until
/// their hold ends, and then convert to MMX once a day at that day's
/// exchange rate; payouts pay MMX.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderBalanceView {
    /// Earnings not converted to MMX yet, held or waiting: the USD balance
    /// less the USD payouts in flight, and never below zero.
    pub pending_payout_microusd: i64,
    /// Released earnings waiting for their conversion to MMX: normally 0,
    /// as a client of before shows it.
    pub available_payout_microusd: i64,
    /// Earnings still held for their rentals' SLA window (1, 5 or 20 days
    /// after they were earned), so that an outage's credit can come from
    /// them.
    pub held_microusd: i64,
    /// USD payouts requested before payouts were in MMX and not confirmed
    /// yet.
    pub on_the_way_microusd: i64,
    /// An outage of one of the provider's hosts is open or its credits are
    /// not settled yet: no earnings convert to MMX until they are.
    pub sla_settlement_pending: bool,
    /// The MMX a payout request can take now, in atomic units (1 MMX is
    /// 1,000,000). Absent from older backends.
    #[serde(default)]
    pub available_payout_mmx_atomic: u64,
    /// The MMX of payouts not confirmed yet whose MMX is known. Absent from
    /// older backends.
    #[serde(default)]
    pub on_the_way_mmx_atomic: u64,
    /// Released earnings wait to convert because no exchange rate is
    /// current. Absent from older backends.
    #[serde(default)]
    pub waiting_for_exchange_rate: bool,
    /// The MMX address every payout goes to, or `None` until it is set with
    /// a signed CLI request.
    pub payout_address: Option<String>,
    /// The MMX paid out by itself, this amount at a time, once the
    /// available MMX reaches it, in atomic units; `None` while automatic
    /// payouts are off, and from older backends.
    #[serde(default)]
    pub automatic_payout_mmx_atomic: Option<u64>,
}

/// A payout always goes to the provider's payout address; a request cannot
/// name another one.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProviderPayoutRequest {
    /// Refused: payouts are in MMX since ghost 1.0.4. Kept so that a
    /// request of an older client reads, and is answered with why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_microusd: Option<u64>,
    /// What to pay out in atomic units of MMX (1 MMX is 1,000,000), at
    /// most what is available. Omit to pay out everything available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_mmx_atomic: Option<u64>,
}

/// Set the address a provider's payouts go to. Only a request signed with
/// the account key may set it; a website session is refused.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetProviderPayoutAddressRequest {
    /// An MMX address controlled by the provider.
    pub address: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderPayoutAddressView {
    pub address: String,
    /// When the address last changed.
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderPayoutState {
    Queued,
    Preparing,
    Submitting,
    Submitted,
    Confirmed,
    /// Held for an operator to check what its transaction paid; its amount
    /// stays reserved.
    UnderReview,
    ActionRequired,
    Cancelled,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderPayoutView {
    pub payout_id: Uuid,
    pub destination_address: String,
    /// What a USD payout, one requested before payouts were in MMX, takes
    /// from the provider's earnings, paid in MMX at the exchange rate when
    /// it is prepared; 0 for an MMX payout.
    pub amount_microusd: u64,
    /// What the payout pays in atomic units of MMX: an MMX payout's from
    /// its request, a USD payout's once it is prepared.
    pub amount_mmx_atomic: Option<u64>,
    pub state: ProviderPayoutState,
    pub chain_transaction_id: Option<String>,
    pub requested_at: DateTime<Utc>,
    pub submitted_at: Option<DateTime<Utc>>,
    pub confirmed_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub waiting_reason: Option<String>,
}

/// One day's conversion of a provider's released earnings to MMX, an item
/// of `ListProviderConversions`' pages.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderConversionView {
    pub conversion_id: Uuid,
    /// The UTC day it converted.
    pub converted_on: chrono::NaiveDate,
    /// The released earnings it converted.
    pub amount_microusd: u64,
    /// The exchange rate it converted at, in USD per MMX, as a decimal
    /// string.
    pub usd_per_mmx: String,
    pub exchange_rate_id: Uuid,
    /// What it converted to, in atomic units of MMX (1 MMX is 1,000,000).
    pub amount_mmx_atomic: u64,
    pub created_at: DateTime<Utc>,
}

/// The best current network test readings of one host, or of the hosts
/// behind one offering. Each direction may be unknown on its own.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct NetworkTestSummaryView {
    pub best_download_bits_per_second: Option<u64>,
    /// The best download reading reached its server's limit; the value is that limit.
    pub best_download_at_limit: bool,
    pub best_upload_bits_per_second: Option<u64>,
    pub best_upload_at_limit: bool,
    pub lowest_latency_ms: Option<u32>,
    /// When the newest eligible report was observed, even if it supplied no
    /// displayed figure. `None` when no report qualifies.
    pub measured_at: Option<DateTime<Utc>>,
    /// The name of the location of the test server each best reading was
    /// taken against. Absent from older backends.
    #[serde(default)]
    pub best_download_location_name: Option<String>,
    #[serde(default)]
    pub best_upload_location_name: Option<String>,
    #[serde(default)]
    pub lowest_latency_location_name: Option<String>,
    /// The country of each of those locations, ISO 3166-1 alpha-2. Absent
    /// from older backends.
    #[serde(default)]
    pub best_download_country_code: Option<String>,
    #[serde(default)]
    pub best_upload_country_code: Option<String>,
    #[serde(default)]
    pub lowest_latency_country_code: Option<String>,
}

/// One host's latest result in a location, with its best current readings there.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostNetworkTestResultView {
    pub server: String,
    pub server_name: String,
    pub location: String,
    pub location_name: String,
    /// The location's country, ISO 3166-1 alpha-2; absent from older backends.
    #[serde(default)]
    pub country_code: String,
    pub observed_at: DateTime<Utc>,
    pub latency_ms: Option<u32>,
    pub download_bits_per_second: Option<u64>,
    pub download_at_limit: bool,
    pub upload_bits_per_second: Option<u64>,
    pub upload_at_limit: bool,
    /// The highest rates and lowest latency in the validity window, independently.
    /// After a move, only tests started at the server's current location qualify.
    /// An empty summary has no eligible reports. `None` is from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best: Option<NetworkTestSummaryView>,
}

/// A host's network summary and per-location results within the validity window.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostNetworkTestsView {
    pub host_id: Uuid,
    pub summary: NetworkTestSummaryView,
    pub results: Vec<HostNetworkTestResultView>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderReliabilityView {
    pub provider_id: Uuid,
    pub window_started_at: DateTime<Utc>,
    pub window_ended_at: DateTime<Utc>,
    pub observed_milliseconds: u64,
    pub online_milliseconds: u64,
    pub uptime_basis_points: Option<u32>,
    pub distinct_rented_instances: u32,
    pub abandoned_instances: u32,
    pub abandonment_basis_points: Option<u32>,
}

/// A provider profile's status. Only an active provider's hosts take
/// rentals and only its page is public.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderStatus {
    Pending,
    Active,
    Suspended,
    Closed,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// [`ProviderHostView::has_cloud_addresses`] from a backend of before,
/// whose cloud hosts all needed addresses (item 335).
const fn has_cloud_addresses_before() -> bool {
    true
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderHostView {
    pub host_id: Uuid,
    pub label: String,
    pub mode: HostMode,
    pub status: String,
    pub location: String,
    /// Provider-controlled admission gate. This does not stop existing guests
    /// or prevent the agent from completing already queued work.
    pub rentals_paused: bool,
    pub active_instance_count: u32,
    pub can_retire: bool,
    pub retired_at: Option<DateTime<Utc>>,
    pub retirement_notice: Option<HostRetirementNoticeView>,
    /// Best current network test readings, or absent without a current result.
    #[serde(default)]
    pub network: Option<NetworkTestSummaryView>,
    /// When this cloud host's public path first answered a check: one of
    /// its pools' addresses through it, or without addresses its Shared IP.
    /// Until then it cannot resume admitting rentals. Always absent for a
    /// home host, whose rentals use the platform's gateways.
    pub public_path_verified_at: Option<DateTime<Utc>>,
    /// Why the last check through this unverified cloud host had no answer
    /// on any of its addresses, or on its Shared IP.
    pub public_path_error: Option<String>,
    /// A check of addresses through this host, or of its Shared IP, is
    /// running now.
    pub public_path_checking: bool,
    /// The host has addresses in its IPv4 pools: a non-disabled one of a
    /// pool that is not deleted. Without them a cloud host rents Shared IP
    /// only and its public path is checked through its Shared IP. Absent
    /// from a backend of before, which needed them: true.
    #[serde(default = "has_cloud_addresses_before")]
    pub has_cloud_addresses: bool,
    /// The host's own public IPv4 address, its Shared IP, as its agent
    /// reports it; absent for a host without one and from a backend of
    /// before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_ipv4: Option<String>,
    /// When the host's last heartbeat arrived; absent before its first.
    #[serde(default)]
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    /// What the host earns now, as its pricing read answers it; absent
    /// before its first publication.
    #[serde(default)]
    pub pricing: Option<HostPricingView>,
    /// The highest published base compute earnings for a current capacity
    /// profile, normalized to the host's saleable vCPUs for a 30-day month.
    /// Absent without a priced current profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest_profile_base_host_earnings_microusd_per_month: Option<u64>,
    /// The maximum combined monthly base compute earnings at current
    /// profile rates, limited by host threads, profile CPU caps and
    /// rentable root pool disk. Absent without a priced current profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_combined_base_host_earnings_microusd_per_month: Option<u64>,
    /// The host's CPU model as its agent reported it; absent before its
    /// first inventory.
    #[serde(default)]
    pub cpu_model: Option<String>,
    /// The memory of all its NUMA nodes, and the capacity of all its
    /// storage pools (root disks and local backups).
    #[serde(default)]
    pub memory_bytes: u64,
    #[serde(default)]
    pub storage_bytes: u64,
    /// The memory installed: the sizes of the memory modules its hardware
    /// report lists, summed; 0 while it lists none.
    #[serde(default)]
    pub installed_memory_bytes: u64,
    /// The storage installed: the capacity of the disks below its storage
    /// pools, a disk that several pools share counted once; 0 while its
    /// inventory names none.
    #[serde(default)]
    pub installed_storage_bytes: u64,
    /// The sum of the current profiles' rentable disk, each limited by
    /// the profile's CPU capacity and the root pool space for guests.
    /// Absent before a profile is bound to a root pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rentable_storage_bytes: Option<u64>,
    /// Its saleable vCPUs: its CPU limit per NUMA node times its allowed
    /// NUMA nodes. 0 before its first inventory, and from a backend of
    /// before.
    #[serde(default)]
    pub saleable_vcpus: u32,
    /// What its rentals hold now of its saleable vCPUs, in thousandths of a
    /// vCPU ([`ProviderHostRentedView::cpu_millis`]). 0 from a backend of
    /// before.
    #[serde(default)]
    pub rented_cpu_millis: u64,
    /// What its rentals earn a 30-day month, after the platform's fee,
    /// projected as a renter's monthly spending is
    /// ([`InstanceProjectionView`]): each current rental's base and address
    /// at their earnings now ([`RentalEarningsView`]), and its CPU above the
    /// base, a cloud host's traffic and the mesh traffic it earns averaged over
    /// the past 30 days. Absent from a backend of before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rentals_earnings_microusd_per_month: Option<u64>,
    /// Thousandths of all its logical CPUs busy, from its current metrics
    /// sample while that sample is live; absent without one, and from a
    /// backend of before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_utilization_millis: Option<u32>,
    /// The kind of drive below its primary capacity profile's root pool
    /// ([`crate::hypervisor::drive_kind`]); absent while that pool names
    /// no device, and from a backend of before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_disk_kind: Option<DriveKind>,
    /// The release its agent reported last and where it stands in the
    /// support window: when the backend stops serving it, and whether it is
    /// below the oldest release the platform serves. Absent from a backend
    /// of before.
    #[serde(default)]
    pub release_support: Option<crate::support_window::ReleaseSupportView>,
    /// Its uptime window, the Uptime tab's 365-day period: back from now by
    /// 365 24-hour days, from its enrollment when later, to its retirement
    /// when retired (empty for a host enrolled this instant); and of it, the
    /// time it was down as the SLA counts it, excusing the platform's
    /// incidents as the credits do. Both 0 from a backend of before.
    #[serde(default)]
    pub uptime_window_milliseconds: u64,
    #[serde(default)]
    pub downtime_milliseconds: u64,
    /// Whether the host is private: only its provider and the accounts the provider allows place
    /// new instances on it, and no public read shows it. False from a backend of before.
    #[serde(default)]
    pub private: bool,
    /// Whether an agent release waits for the provider's approval
    /// ([`HostAgentUpdateView::pending_approval`]). False from a backend of
    /// before.
    #[serde(default)]
    pub agent_update_pending: bool,
    /// The checks its first opening for rentals waits for, in order, while
    /// it has never been opened and is not retired; absent once it has
    /// been, and from a backend of before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening_checks: Option<Vec<HostOpeningCheckView>>,
    /// The upload speed its provider set, in Mbit/s (item 281b); absent while none is, and from
    /// a backend of before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_mbit: Option<u32>,
}

/// One check a host's first opening for rentals waits for.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HostOpeningCheckView {
    pub check: HostOpeningCheck,
    pub state: HostOpeningCheckState,
    /// What failed, on a failed check.
    #[serde(default)]
    pub detail: Option<String>,
}

/// What a host's opening check tests.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostOpeningCheck {
    /// Its agent reports in and has sent its inventory.
    AgentOnline,
    /// A network test of it settled, with a reading or without one (left
    /// out on a platform without a test server).
    NetworkTested,
    /// Its router's kernel takes the firewall rules.
    RouterRules,
    /// Its prices are published.
    PricesPublished,
    /// An address of its pools answered through it (a cloud host's only).
    PublicPathVerified,
    /// A check of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// Where a host's opening check stands.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostOpeningCheckState {
    Passed,
    Pending,
    Failed,
    /// A state of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum ProviderIncidentSeverity {
    Info,
    Warning,
    Error,
    Critical,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum ProviderIncidentState {
    Open,
    Acknowledged,
    Resolved,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderIncidentView {
    pub incident_id: Uuid,
    pub provider_id: Uuid,
    pub fingerprint: String,
    pub kind: String,
    pub severity: ProviderIncidentSeverity,
    pub state: ProviderIncidentState,
    pub title: String,
    pub summary: String,
    pub recommended_action: Option<String>,
    /// Sanitized operational data only; renter initialization data and guest
    /// secrets are never included.
    pub context: serde_json::Value,
    pub host_id: Option<Uuid>,
    pub job_id: Option<Uuid>,
    pub cloud_ip_address_id: Option<Uuid>,
    /// The address `cloud_ip_address_id` names, and its pool, while they
    /// are there.
    pub cloud_ip_address: Option<IncidentAddressView>,
    pub first_occurred_at: DateTime<Utc>,
    pub last_occurred_at: DateTime<Utc>,
    pub occurrence_count: u64,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
}

/// The address an incident is about, in its pool.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IncidentAddressView {
    pub address: String,
    pub pool_id: Uuid,
    pub pool_label: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetProviderIncidentStateRequest {
    #[serde(deserialize_with = "known")]
    pub state: ProviderIncidentState,
}

/// The query of `GET /v1/provider/uptime` (`GetProviderUptime`), each field
/// a parameter of its name: the uptime of the account's providers' hosts by
/// label, those after the host `after` names, `limit` of them (100 by
/// default, 1 to 200), or of the one host `host` names (which no
/// other parameter goes with). Retired hosts are left out unless `retired`
/// is true (a host `host` names is answered either way, and an `after`
/// naming a retired host is only a position). The backend refuses a
/// parameter it does not know and a value it cannot read (400,
/// `invalid_query`). Serialized, absent fields are left out, in the order
/// of the fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderUptimeQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    /// Whether retired hosts are listed too (false when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired: Option<bool>,
}

/// The query of `GET /v1/provider/outages` (`ListProviderOutages`), each
/// field a parameter of its name: the outages of the account's providers'
/// hosts, newest first, of one host when given, and those that started on
/// the UTC days `from` to `to` (both included) when given. The backend
/// refuses a parameter it does not know and a value it cannot read (400,
/// `invalid_query`), a `to` before the `from`, a `from` or `to` before
/// 2000-01-01 or after 9999-12-31, and a `cursor` that is not a page's
/// `next_cursor` and a `limit` out of 1 to 200 (50 by default).
/// Without `from` the last 365 days are listed, and without `to` the days up
/// to today.
/// Serialized, absent fields are left out, in the order of the fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderOutageListQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<chrono::NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<chrono::NaiveDate>,
    /// Where the page starts: the `next_cursor` of the page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
}

/// The uptime of the providers' hosts over the last 30, 90 and 365 days
/// (`GetProviderUptime`), host by host in the order of their labels.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderUptimeView {
    pub hosts: Vec<HostUptimeView>,
    /// Whether hosts follow the last one listed (read again with
    /// `after`).
    #[serde(default)]
    pub more: bool,
}

/// One host's uptime in each period.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HostUptimeView {
    pub host_id: Uuid,
    pub label: String,
    /// The uptime the host's provider promises its renters, in basis
    /// points (9 900 is 99.00 %).
    pub sla_target_basis_points: u32,
    /// When the host was retired; absent for a host that is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<DateTime<Utc>>,
    /// The last 30, 90 and 365 days, in that order.
    pub periods: Vec<UptimePeriodView>,
}

/// A host's uptime over the last `days` days (from its enrollment when
/// that is later, to its retirement when retired), counted as the SLA
/// credits count it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UptimePeriodView {
    pub days: u32,
    /// The time the host existed in the period.
    pub window_milliseconds: u64,
    /// The time it was down, in all.
    pub downtime_milliseconds: u64,
    /// Of it, the time the platform's fault excuses.
    pub excluded_milliseconds: u64,
    /// The rest of it, the downtime that counts against the host.
    pub counted_milliseconds: u64,
    /// The uptime that counts, in basis points, rounded down; none for an
    /// empty window.
    pub uptime_basis_points: Option<u32>,
    /// Whether that is below the host's target.
    pub below_target: bool,
    /// The SLA credits of the outages that started in the period: asked
    /// for, and settled so far.
    pub credits_requested_microusd: u64,
    pub credits_settled_microusd: u64,
    /// Whether an outage of the period is still to be settled, so its
    /// credits can still grow.
    pub credits_settling: bool,
}

/// One page of outages, newest first, with the totals of everything the
/// filters match (`ListProviderOutages`).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderOutagePage {
    pub items: Vec<ProviderOutageView>,
    pub next_cursor: Option<String>,
    pub totals: ProviderOutageTotals,
}

/// What the outages the filters match came to, all pages together.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderOutageTotals {
    pub outages: u64,
    /// Their time, as an outage's own view has it, an ongoing one up to
    /// now.
    pub duration_milliseconds: u64,
    pub excluded_milliseconds: u64,
    pub counted_milliseconds: u64,
    pub credits_requested_microusd: u64,
    pub credits_settled_microusd: u64,
    /// How many of them are still to be settled.
    pub settling: u64,
}

/// One outage of a host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderOutageView {
    pub outage_id: Uuid,
    pub host_id: Uuid,
    pub host_label: String,
    /// When the host was retired; absent for a host that is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_retired_at: Option<DateTime<Utc>>,
    pub started_at: DateTime<Utc>,
    /// None while it lasts.
    pub ended_at: Option<DateTime<Utc>>,
    /// Its length, up to now while it lasts.
    pub duration_milliseconds: u64,
    /// `heartbeat_timeout`, `operator` or `maintenance`.
    pub reason: String,
    /// The part the platform's fault excuses.
    pub excluded_milliseconds: u64,
    /// The rest, which counts against the host.
    pub counted_milliseconds: u64,
    /// The rentals it touched: those billed on the host at any time in it.
    pub rentals: u32,
    pub credits_requested_microusd: u64,
    pub credits_settled_microusd: u64,
    /// Whether its credits are not final: it lasts, or its rentals are
    /// not all credited yet.
    pub settling: bool,
}

/// An outage with its rentals (`GetProviderOutage`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderOutageDetailView {
    pub outage: ProviderOutageView,
    /// The rentals it touched, each with the credit it was owed. A rental
    /// not credited yet is listed without one.
    pub rentals: Vec<ProviderOutageRentalView>,
    /// The incident it raised, while that still records this outage.
    pub incident_id: Option<Uuid>,
}

/// A rental an outage touched.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderOutageRentalView {
    pub instance_id: Uuid,
    /// The multiple of the base price its SLA credits (1, 5 or 20).
    pub credit_multiplier: u32,
    /// None before the rental is credited.
    pub credit: Option<ProviderOutageCreditView>,
}

/// The credit one rental was owed for an outage.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderOutageCreditView {
    /// The downtime that counted for the rental.
    pub outage_milliseconds: u64,
    pub requested_credit_microusd: u64,
    pub settled_credit_microusd: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum SupportTicketCategory {
    Account,
    Billing,
    Provisioning,
    Networking,
    #[cfg_attr(feature = "clap", value(alias = "backup-restore"))]
    BackupRestore,
    #[cfg_attr(feature = "clap", value(alias = "provider-host"))]
    ProviderHost,
    Abuse,
    Other,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum SupportTicketPriority {
    Low,
    Normal,
    High,
    Urgent,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum SupportTicketState {
    Open,
    Waiting,
    Resolved,
    Closed,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum SupportWaitingOn {
    User,
    Support,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

/// What a ticket is about, as the backend shows it: a kind a newer backend
/// adds reads as [`Self::Unknown`], whatever it carries.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SupportTicketResource {
    Instance {
        instance_id: Uuid,
    },
    Backup {
        backup_id: Uuid,
    },
    LedgerTransaction {
        ledger_transaction_id: Uuid,
    },
    Host {
        host_id: Uuid,
    },
    ProviderIncident {
        provider_incident_id: Uuid,
    },
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// What a new ticket is about, as its request names it: the kinds and the
/// fields this backend knows, and nothing else.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SupportTicketResourceInput {
    Instance { instance_id: Uuid },
    Backup { backup_id: Uuid },
    LedgerTransaction { ledger_transaction_id: Uuid },
    Host { host_id: Uuid },
    ProviderIncident { provider_incident_id: Uuid },
}

impl From<SupportTicketResourceInput> for SupportTicketResource {
    fn from(input: SupportTicketResourceInput) -> Self {
        match input {
            SupportTicketResourceInput::Instance { instance_id } => Self::Instance { instance_id },
            SupportTicketResourceInput::Backup { backup_id } => Self::Backup { backup_id },
            SupportTicketResourceInput::LedgerTransaction {
                ledger_transaction_id,
            } => Self::LedgerTransaction {
                ledger_transaction_id,
            },
            SupportTicketResourceInput::Host { host_id } => Self::Host { host_id },
            SupportTicketResourceInput::ProviderIncident {
                provider_incident_id,
            } => Self::ProviderIncident {
                provider_incident_id,
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SupportTicketSummaryView {
    pub ticket_id: Uuid,
    /// Short public alias for the requesting account. This is primarily useful
    /// in the operator queue and is not an authentication identifier.
    pub account_alias: String,
    pub category: SupportTicketCategory,
    pub priority: SupportTicketPriority,
    pub state: SupportTicketState,
    pub waiting_on: Option<SupportWaitingOn>,
    pub subject: String,
    pub resource: Option<SupportTicketResource>,
    pub message_count: u32,
    pub last_message_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub closed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SupportTicketMessageView {
    pub message_id: Uuid,
    pub message_number: u32,
    pub author_role: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SupportTicketView {
    pub ticket: SupportTicketSummaryView,
    pub messages: Vec<SupportTicketMessageView>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSupportTicketRequest {
    #[serde(deserialize_with = "known")]
    pub category: SupportTicketCategory,
    #[serde(deserialize_with = "known")]
    pub priority: SupportTicketPriority,
    pub subject: String,
    pub message: String,
    pub resource: Option<SupportTicketResourceInput>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddSupportTicketMessageRequest {
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetSupportTicketStateRequest {
    #[serde(deserialize_with = "known")]
    pub state: SupportTicketState,
    #[serde(default, deserialize_with = "known_option")]
    pub waiting_on: Option<SupportWaitingOn>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetHostRentalPauseRequest {
    pub paused: bool,
}

/// How a host takes new agent releases: on the provider's approval of each
/// one (`Manual`, the default) or from the operator's rollouts
/// (`Automatic`).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentUpdatePolicy {
    #[default]
    Manual,
    Automatic,
    /// A policy of a newer backend.
    #[serde(other)]
    Unknown,
}

/// Where one attempt to update a host's agent is.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentUpdateState {
    PendingApproval,
    Approved,
    Ordered,
    Staged,
    Applying,
    Succeeded,
    RolledBack,
    Failed,
    Cancelled,
    /// A state of a newer backend.
    #[serde(other)]
    Unknown,
}

/// A weekly maintenance window in UTC, on the days of `days`: bit 0 is
/// Monday and bit 6 Sunday. It opens `start_minute` minutes after midnight
/// of each of them, and stays open for `minutes`, 60 to 1440; it may run
/// into the next day.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AgentUpdateWindow {
    pub days: u8,
    pub start_minute: u16,
    pub minutes: u16,
}

/// One attempt to update a host's agent.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AgentUpdateAttemptView {
    pub update_id: Uuid,
    pub release: String,
    pub state: AgentUpdateState,
    /// The operator's rollout that asked for it, if one did.
    pub rollout_id: Option<Uuid>,
    pub failure_code: Option<String>,
    pub detail: Option<String>,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// A host's agent: what it runs, what it may take, and how it took it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[expect(clippy::struct_excessive_bools, reason = "each is a fact of its own")]
pub struct HostAgentUpdateView {
    pub host_id: Uuid,
    /// The release its agent last reported.
    pub installed_release: Option<String>,
    /// Whether its agent can update itself.
    pub remote_updates: bool,
    /// Whether the host's own file refuses remote updates.
    pub locally_disabled: bool,
    /// The newest release of the hypervisor channel, when it is known.
    pub channel_release: Option<String>,
    /// The command that updates an agent that cannot update itself.
    pub install_command: Option<String>,
    /// Whether this backend's release channel cannot name one release, so
    /// that an approved attempt waits.
    pub named_release_unavailable: bool,
    pub policy: AgentUpdatePolicy,
    /// Whether a pause holds now.
    pub paused: bool,
    /// When it ends; none while it holds until it is lifted.
    pub paused_until: Option<DateTime<Utc>>,
    pub window: Option<AgentUpdateWindow>,
    /// Names the policy, pause and window of this answer, for
    /// [`SetAgentUpdatePolicyRequest::policy_revision`]; none from a backend
    /// of before.
    #[serde(default)]
    pub policy_revision: Option<String>,
    /// The attempt in progress.
    pub target: Option<AgentUpdateAttemptView>,
    /// The release that waits for the provider's approval.
    pub pending_approval: Option<String>,
    /// The newest attempt that failed or was rolled back.
    pub last_failure: Option<AgentUpdateAttemptView>,
    /// The newest attempts, at most 20, the newest first.
    pub history: Vec<AgentUpdateAttemptView>,
}

/// A host's update policy, whole (`SetHostAgentUpdatePolicy`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetAgentUpdatePolicyRequest {
    #[serde(deserialize_with = "known")]
    pub policy: AgentUpdatePolicy,
    pub paused: bool,
    /// When a pause ends; none for a pause until it is lifted.
    #[serde(default)]
    pub paused_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub window: Option<AgentUpdateWindow>,
    /// The [`HostAgentUpdateView::policy_revision`] the rest was taken from:
    /// a host that no longer answers it refuses the change, for a page that
    /// stayed open. Left out, the change replaces what is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<String>,
}

/// Approve one exact release for a host (`ApproveHostAgentUpdate`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveAgentUpdateRequest {
    pub release: String,
}

/// Names the attempt to retry or cancel (`RetryHostAgentUpdate`,
/// `CancelHostAgentUpdate`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentUpdateAttemptRequest {
    pub update_id: Uuid,
}

/// Where a host's agent stands on the provider's Agents tab, decided once
/// by the backend.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderAgentState {
    UpToDate,
    /// The channel's newest release is newer than the host's.
    UpdateAvailable,
    /// An approved attempt is on its way or being applied.
    Updating,
    /// The newest attempt failed or was rolled back, and the host is on no
    /// newer release since.
    Failed,
    /// The host is not reporting, whatever else holds.
    Offline,
    /// The agent cannot update itself: it is updated by hand.
    ManualOnly,
    /// A state of a newer backend.
    #[serde(other)]
    Unknown,
}

/// Where an update of all of a provider's hosts is.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentUpdateSequenceState {
    Running,
    /// Every host was updated or skipped.
    Completed,
    /// The provider stopped it.
    Stopped,
    /// A host's update failed, which stopped it.
    Failed,
    /// A state of a newer backend.
    #[serde(other)]
    Unknown,
}

/// Where one host of an update of all hosts is.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentUpdateSequenceHostPhase {
    Waiting,
    Updating,
    Succeeded,
    Failed,
    /// Its turn came and it could not take the update; `reason` says why.
    Skipped,
    /// It was not updated: the sequence stopped, or its update was
    /// cancelled; `reason` says which.
    Cancelled,
    /// A phase of a newer backend.
    #[serde(other)]
    Unknown,
}

/// One enrolled host's agent on the provider's Agents tab.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[expect(clippy::struct_excessive_bools, reason = "each is a fact of its own")]
pub struct ProviderAgentHostView {
    pub host_id: Uuid,
    pub host_label: String,
    /// The release its agent last reported.
    pub installed_release: Option<String>,
    /// Whether its agent can update itself.
    pub remote_updates: bool,
    /// Whether it reports to the platform.
    pub online: bool,
    pub policy: AgentUpdatePolicy,
    /// Whether a pause holds now.
    pub paused: bool,
    /// Whether the host's own file refuses remote updates.
    pub locally_disabled: bool,
    pub window: Option<AgentUpdateWindow>,
    pub state: ProviderAgentState,
    /// Its open attempt, or else its newest.
    pub attempt: Option<AgentUpdateAttemptView>,
}

/// One host of an update of all hosts.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AgentUpdateSequenceHostView {
    pub host_id: Uuid,
    pub host_label: String,
    /// Its turn, from 1.
    pub position: u32,
    pub phase: AgentUpdateSequenceHostPhase,
    /// Why it was skipped or cancelled: `offline`, `paused`,
    /// `locally_disabled`, `window_closed`, `other_update`, `retired`,
    /// `cannot_update`, `refused`, `stopped`, `sequence_failed`,
    /// `update_cancelled`, `provider_inactive`; or a newer backend's word.
    pub reason: Option<String>,
    /// The attempt its turn approved or took over.
    pub update_id: Option<Uuid>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// An update of all of a provider's hosts to one release, one host at a
/// time (`StartAgentUpdateSequence`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AgentUpdateSequenceView {
    pub sequence_id: Uuid,
    pub release: String,
    pub state: AgentUpdateSequenceState,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    /// Whether the provider asked it to stop.
    #[serde(default)]
    pub stop_requested: bool,
    /// The host whose failure stopped it.
    pub failed_host_id: Option<Uuid>,
    /// That host's failure code.
    pub failure: Option<String>,
    /// Its hosts in their turn's order.
    pub hosts: Vec<AgentUpdateSequenceHostView>,
}

/// The provider's Agents tab (`GetProviderAgents`): every enrolled host
/// that is not retired, by label, at most 500.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderAgentsView {
    /// The newest release of the hypervisor channel, when it is known.
    pub channel_release: Option<String>,
    pub hosts: Vec<ProviderAgentHostView>,
    /// Whether the provider has more hosts than are listed.
    #[serde(default)]
    pub truncated: bool,
    /// The update of all hosts that runs, or the last one when it ended in
    /// the last 24 hours.
    #[serde(default)]
    pub sequence: Option<AgentUpdateSequenceView>,
}

/// Update every host that can take `release` now, one at a time
/// (`StartAgentUpdateSequence`). `release` is the channel's newest, as the
/// page or command read it: one that is no longer the channel's is refused.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StartAgentUpdateSequenceRequest {
    pub release: String,
}

/// Make a host private or public again (`SetHostPrivate`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetHostPrivateRequest {
    pub private: bool,
}

/// Set or clear a host's upload speed (`SetHostUplink`, item 281b).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetHostUplinkRequest {
    /// The provider's known upload speed in Mbit/s, 1 to 100,000. `None` clears it. Required on
    /// the wire: a missing field is refused, `null` clears, so a client that drops it never
    /// clears a figure the provider set.
    #[serde(deserialize_with = "Option::deserialize")]
    pub uplink_mbit: Option<u32>,
}

/// Whether a host is private, and what of accounts its provider does not allow is on it: their live
/// instances and local backups, which stay as they are while it is private (they run, reinstall,
/// upgrade in place and are billed as before; only new instances are refused). `GetHostPrivacy`
/// answers it before a change, so the provider sees what stays before it confirms; `SetHostPrivate`
/// after.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostPrivacyView {
    pub host_id: Uuid,
    pub private: bool,
    /// The host's instances, not deleted or failed, of accounts the
    /// provider does not allow.
    pub kept_instances: u32,
    /// The local backups stored on the host, not deleted, of such accounts.
    pub kept_local_backups: u32,
}

/// A global IPv6 prefix a gateway or a cloud host reports (item 463), and whether its guests take
/// their addresses from it: `ListGatewayIpv6Prefixes` and `ListHostIpv6Prefixes` list them, and
/// `ChangeGatewayIpv6Prefix` and `ChangeHostIpv6Prefix` activate or disable one.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Ipv6PrefixView {
    pub id: Uuid,
    /// The prefix with its length, such as `2001:db8:1:2::/64`.
    pub prefix: String,
    /// The interface the machine reports it on.
    pub interface: String,
    /// How its provider delivers it, as its activation named it: `on_link` (guests get a /128
    /// each) or `routed` (a /80 each); `on_link` before its first activation.
    pub delivery: String,
    /// `reported`, `active` (guests take addresses from it) or `disabled`.
    pub status: String,
    /// Since when the machine's reports no longer name it.
    #[serde(default)]
    pub missing_since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub activated_at: Option<DateTime<Utc>>,
    /// The guests holding an address of it now.
    #[serde(default)]
    pub held_addresses: u32,
    pub reported_at: DateTime<Utc>,
}

/// What `ChangeHostIpv6Prefix` does with a prefix (item 463): `activate` names how the host's
/// provider delivers it, `on_link` or `routed`; `disable` names none and may send no body.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ipv6PrefixChangeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<String>,
}

/// An account a provider allows on its private hosts, as the provider added it, and what of it is
/// on those hosts: its live instances and local backups, which stay should the provider remove it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PrivateRenterView {
    pub account_alias: String,
    pub added_at: DateTime<Utc>,
    #[serde(default)]
    pub kept_instances: u32,
    #[serde(default)]
    pub kept_local_backups: u32,
}

/// Where a provider's request for its own display name stands (item 82).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderDisplayNameStatus {
    /// Waiting for the operator; its charge is held.
    Open,
    /// The name is the provider's; its charge went to the platform.
    Approved,
    /// The operator refused it, saying why; its charge was released.
    Rejected,
    /// The provider withdrew it, or its account was closed; its charge was
    /// released.
    Withdrawn,
    /// A status of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// The provider's display name, as its renters and the public see it,
/// with its account's alias, what a request for another name holds, and
/// the request open or last refused (`GetProviderDisplayName`, item 82).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderDisplayNameView {
    /// The provider, whose public page shows the name.
    #[serde(default)]
    pub provider_id: Option<Uuid>,
    /// The name shown: the alias until the operator approves one.
    pub name: String,
    /// The approved HTTPS website.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website_url: Option<String>,
    /// The account's alias, shown beside a chosen name everywhere.
    pub alias: String,
    /// Whether the name is one the provider chose, not the alias.
    #[serde(default)]
    pub chosen: bool,
    /// What a request holds now, and its approval charges.
    #[serde(default)]
    pub charge_microusd: u64,
    /// The request waiting for the operator, if any.
    #[serde(default)]
    pub request: Option<ProviderDisplayNameRequestView>,
    /// The latest request the operator refused, when no request was
    /// decided after it.
    #[serde(default)]
    pub last_decision: Option<ProviderDisplayNameDecisionView>,
}

/// A provider's open request for a display name.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderDisplayNameRequestView {
    pub id: Uuid,
    pub name: String,
    /// The proposed HTTPS website.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website_url: Option<String>,
    /// What it holds, and its approval charges.
    pub amount_microusd: u64,
    pub created_at: DateTime<Utc>,
}

/// A provider's request for a display name, decided.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderDisplayNameDecisionView {
    pub name: String,
    /// The proposed HTTPS website.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website_url: Option<String>,
    pub status: ProviderDisplayNameStatus,
    /// The operator's reason of a rejection.
    #[serde(default)]
    pub reason: Option<String>,
    pub decided_at: DateTime<Utc>,
}

/// Ask for a display name (`RequestProviderDisplayName`): 3 to 40 letters,
/// digits, spaces, `.`, `-` and `&`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestProviderDisplayNameRequest {
    pub name: String,
    /// Omit to retain the approved website. Null or blank removes it.
    #[serde(
        default,
        deserialize_with = "nullable_string_patch",
        skip_serializing_if = "Option::is_none"
    )]
    pub website_url: Option<Option<String>>,
}

/// The provider's security deposit (`GetProviderSecurityDeposit`, item
/// 243): what it holds, what renters see of it, its open withdrawals and
/// what the platform kept of it last. Fields added later are optional.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderSecurityDepositView {
    /// What the deposit holds, its open withdrawals included.
    #[serde(default)]
    pub held_microusd: u64,
    /// What renters see: what is held less the open withdrawals.
    #[serde(default)]
    pub shown_microusd: u64,
    /// The withdrawals not paid yet, oldest first.
    #[serde(default)]
    pub withdrawals: Vec<SecurityDepositWithdrawalView>,
    /// What the platform kept of the deposit last, if anything.
    #[serde(default)]
    pub last_forfeit: Option<SecurityDepositForfeitView>,
    /// How many days after it is asked for a withdrawal is paid.
    #[serde(default)]
    pub withdrawal_wait_days: u32,
}

/// A withdrawal of a provider's security deposit, waiting to be paid back
/// to its owner's balance.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SecurityDepositWithdrawalView {
    pub id: Uuid,
    pub amount_microusd: u64,
    pub requested_at: DateTime<Utc>,
    /// When it is paid, unless the provider is suspended then.
    pub payable_at: DateTime<Utc>,
}

/// What the platform kept of a provider's security deposit, and why.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SecurityDepositForfeitView {
    pub amount_microusd: u64,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

/// Add to the provider's security deposit from the owner's balance
/// (`AddProviderSecurityDeposit`): whole cents, at least $1.00.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddProviderSecurityDepositRequest {
    pub amount_microusd: u64,
}

/// Withdraw from the provider's security deposit
/// (`WithdrawProviderSecurityDeposit`): whole cents, at most what is held
/// less the open withdrawals; paid to the owner's balance 30 days later.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawProviderSecurityDepositRequest {
    pub amount_microusd: u64,
}

/// Allow an account on the provider's private hosts, by its alias
/// (`AddPrivateRenter`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddPrivateRenterRequest {
    pub alias: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleHostRetirementRequest {
    /// Server-timed notice period. Seven full days is the minimum.
    pub notice_period_days: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeclareHostEmergencyRequest {
    /// Provider-visible and renter-visible explanation. Never include secrets.
    pub reason: String,
}

/// The local backups of a host declared lost that its provider can upload
/// as hosted backups (`ProviderHostBackupRecovery`, item 322), a page of
/// them oldest first, read with [`PageQuery`]'s `cursor` and `limit`. The
/// provider sees each backup's ID and figures, never its renter.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct HostBackupRecoveryView {
    /// The end of the 14 days after the host's emergency in which its local
    /// backups can be recovered; also once it has passed. None for a host
    /// that was not declared lost, which lists no backups.
    #[serde(default)]
    pub recover_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub backups: Vec<RecoverableBackupView>,
    /// The cursor of the next page, while one follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One local backup of a lost host, as the provider finds and uploads it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RecoverableBackupView {
    pub backup_id: Uuid,
    /// The artifact's name in its pool: `ghb-<simple id>.ghb` in a file
    /// pool's directory, `ghb-<simple id>` among a volume group's logical
    /// volumes (`/dev/<VG>`).
    pub artifact_name: String,
    /// The backup pool that held it, by the host's name for it.
    pub pool_external_id: String,
    pub pool_backend: StorageBackend,
    /// The artifact's recorded size: a file is exactly this long, and only
    /// this much of a logical volume is the artifact.
    pub size_bytes: u64,
    /// The artifact's recorded SHA-256, lowercase hex.
    pub sha256: String,
    pub state: BackupRecoveryState,
    /// While uploading: the parts committed so far, and of how many.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parts_committed: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_count: Option<u32>,
}

/// Where the recovery of one lost host's local backup stands.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupRecoveryState {
    /// Not uploaded yet, and the window is open.
    Waiting,
    /// Its upload has begun.
    Uploading,
    /// Uploaded: it is a hosted backup now.
    Recovered,
    /// Deleted: by its renter, or at the end of the window.
    Deleted,
    /// Its artifact was gone already.
    Lost,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// One step of a lost host's backup upload (`RecoverHostBackup`), which
/// the provider's `ghost provider host recover-backups` signs.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoverHostBackupRequest {
    /// Start, or resume, the backup's upload. `header` is the artifact's
    /// first [`BACKUP_HEADER_BYTES`] bytes, unpadded base64url: the
    /// backend checks it against the backup and keeps its wrapped data key.
    Begin { header: String },
    /// A presigned PUT for one part of its exact size: the upload's part
    /// size, the last part the rest. `content_md5` is the part's MD5,
    /// unpadded base64url.
    AuthorizePart {
        part_number: u32,
        size_bytes: u64,
        content_md5: String,
    },
    /// Record a part S3 has, with the `ETag` it answered.
    CommitPart { part_number: u32, etag: String },
    /// Finish: `sha256` is the whole artifact's, lowercase hex, which must
    /// be the one recorded when the backup was made.
    Complete { sha256: String },
    /// Discard the upload; the backup waits again.
    Abort,
}

/// The size of a backup artifact's header: its magic, backup ID, disk
/// size, chunk size, recipient fingerprint, nonce prefix and wrapped data
/// key.
pub const BACKUP_HEADER_BYTES: usize = 170;

/// What one step of a backup's recovery answered.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum RecoverHostBackupView {
    /// The upload's layout and the parts committed already.
    Begun {
        part_bytes: u64,
        part_count: u32,
        committed: Vec<u32>,
    },
    /// Where to PUT the part, with these headers, before `expires_at`.
    PartAuthorized {
        part_number: u32,
        url: String,
        headers: Vec<PresignedHeaderView>,
        expires_at: DateTime<Utc>,
    },
    PartCommitted {
        part_number: u32,
    },
    /// The backup is the renter's hosted backup now, until `expires_at`.
    Completed {
        expires_at: DateTime<Utc>,
    },
    Aborted,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// A header a presigned request must carry as signed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PresignedHeaderView {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleInstanceRetirementRequest {
    /// Seven full days is the minimum.
    pub notice_period_days: u32,
    pub reason: Option<String>,
}

/// The signed release channels a deployment offers for download: the
/// hypervisor agent, the CLI and ghostd. Each names its manifest and the install
/// script the backend serves for it; the one release public key verifies
/// every manifest. A channel is absent until the operator configures it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReleaseChannelsView {
    pub release_public_key_pem: Option<String>,
    pub hypervisor: Option<ReleaseChannelView>,
    pub cli: Option<ReleaseChannelView>,
    /// ghostd, the daemon on an instance; absent from a backend of before.
    #[serde(default)]
    pub ghostd: Option<ReleaseChannelView>,
    /// The container machines' kernel; absent from a backend of before.
    #[serde(default)]
    pub kernel: Option<KernelChannelView>,
    /// The rescue system; absent from a backend of before.
    #[serde(default)]
    pub rescue: Option<RescueChannelView>,
}

/// The kernel release channel; it has no install script.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct KernelChannelView {
    pub manifest_url: String,
    /// The verified current kernel release (`6.18.57-gh1`); absent until
    /// a release is available.
    #[serde(default)]
    pub release: Option<String>,
}

/// The rescue release channel; it has no install script.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RescueChannelView {
    pub manifest_url: String,
    /// The verified current rescue release (`13.4-r1`); absent until
    /// a release is available.
    #[serde(default)]
    pub release: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReleaseChannelView {
    pub manifest_url: String,
    /// The install script: `curl -fsSL URL | sudo sh` for the hypervisor
    /// agent, `curl -fsSL URL | sh` for the CLI and ghostd.
    pub install_url: String,
}

/// The provider's full host view: listing, latest heartbeat, hardware
/// and inventory, allocated and free capacity per NUMA node and storage
/// pool, and current host and rental resource usage.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderHostDetailView {
    pub host: ProviderHostView,
    /// The host's saleable vCPUs: its CPU limit per NUMA node times its
    /// allowed NUMA nodes, what a whole-host compute total is kept for.
    #[serde(default)]
    pub saleable_vcpus: u32,
    /// The memory the host gives a VM for each logical CPU it reserves.
    pub memory_bytes_per_cpu_core: u64,
    /// The root disk the host gives a VM for each logical CPU it reserves.
    /// 0 from a backend of before.
    #[serde(default)]
    pub root_storage_bytes_per_cpu_core: u64,
    /// What the host's rentals hold now of its capacity.
    #[serde(default)]
    pub rented: ProviderHostRentedView,
    /// The least memory the platform offers a new VM with.
    pub minimum_instance_memory_bytes: u64,
    /// The sizes the host would offer that have less memory than that and
    /// are not offered. A larger `memory_bytes_per_cpu_core`, which takes
    /// a new enrollment, brings them back.
    pub sizes_below_minimum_memory: Vec<HostSizeView>,
    /// The least root disk the platform offers a new VM with; 0 from a
    /// backend of before.
    #[serde(default)]
    pub minimum_instance_disk_bytes: u64,
    /// The least memory the platform offers a new container instance with
    /// (`minimum_container_memory_bytes`); 0 from a backend of before.
    #[serde(default)]
    pub minimum_container_memory_bytes: u64,
    /// The least root disk the platform offers a new container instance
    /// with (`minimum_container_disk_bytes`); 0 from a backend of before.
    #[serde(default)]
    pub minimum_container_disk_bytes: u64,
    /// The sizes the host would offer that have less root disk than that
    /// and are not offered (a size may be in both lists). A larger
    /// `root_storage_bytes_per_cpu_core`, which takes a new enrollment,
    /// brings them back.
    #[serde(default)]
    pub sizes_below_minimum_disk: Vec<HostSizeView>,
    /// Whether the host's agent takes the sizes with 1.5 times the memory
    /// and disk of the cores they reserve, which only such a host offers;
    /// false from a backend of before.
    #[serde(default)]
    pub extra_memory_sizes: bool,
    /// Whether the host's agent takes Shared 16x sizes. False from an older backend.
    #[serde(default)]
    pub shared_16x_sizes: bool,
    /// The least the host's whole compute earnings may be in a publication
    /// of its pricing (item 203), in micro-USD a 30-day month: the
    /// platform's least per vCPU and per GiB of RAM over what the host
    /// sells. 0 when there is none, and from a backend of before.
    #[serde(default)]
    pub minimum_compute_earnings_microusd_per_month: u64,
    /// The revisions of the host's capacity profile, the newest (the
    /// profile now) first, at most 100: revision 1 is the enrollment's,
    /// and each accepted increase adds one.
    #[serde(default)]
    pub capacity_revisions: Vec<HostCapacityRevisionView>,
    /// The host's live capacity profiles, the primary first and then by
    /// ordinal (item 257d); empty from a backend of before. The scalars
    /// above (`root_storage_bytes_per_cpu_core`, the sizes below the
    /// minimums) stay the primary's.
    #[serde(default)]
    pub capacity_profiles: Vec<ProviderCapacityProfileView>,
    pub agent_version: String,
    pub heartbeat_interval_seconds: u32,
    pub inventory_revision: Option<Uuid>,
    pub inventory_collected_at: Option<DateTime<Utc>>,
    pub heartbeat: Option<ProviderHostHeartbeatView>,
    pub hardware: ProviderHostHardwareView,
    pub numa_nodes: Vec<ProviderHostNumaNodeView>,
    pub storage_pools: Vec<ProviderHostStoragePoolView>,
    /// The provider's shared backup store as this host sees it.
    #[serde(default)]
    pub backup_store: Option<ProviderHostBackupStoreView>,
    /// The latest current metrics, in the shape of one `current` item of
    /// the host metrics page; absent before the first host sample.
    pub current: Option<serde_json::Value>,
    /// What the host's agent reported last of the catalog images it keeps
    /// downloaded ahead of demand; absent on a host that downloads an image
    /// only when a VM needs it.
    #[serde(default)]
    pub image_cache: Option<HostImageCacheView>,
}

/// What a host's rentals hold now of its capacity: every rental whose
/// capacity is reserved on it, running or stopped, until it is deleted.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderHostRentedView {
    /// The rentals.
    pub instance_count: u32,
    /// Their CPU, in thousandths of a vCPU of the host's saleable vCPUs: a
    /// VM of 2 vCPUs on half cores holds 1,000.
    pub cpu_millis: u64,
    /// Their sizes' RAM.
    pub memory_bytes: u64,
    /// Their root disks' sizes.
    pub root_disk_bytes: u64,
}

/// The image cache of a host that downloads the catalog's images ahead of
/// demand, as its agent reported it last.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostImageCacheView {
    pub reported_at: DateTime<Utc>,
    /// What the cached images take, and the most they may take
    /// (`image_cache_max_bytes`).
    pub cached_bytes: u64,
    pub limit_bytes: u64,
    /// The size of the cache's filesystem and what is free of it.
    pub filesystem_total_bytes: u64,
    pub filesystem_free_bytes: u64,
    /// The rate pre-downloads keep to.
    pub rate_bits_per_second: u64,
    /// Every image the agent keeps, in the order it downloads them.
    pub images: Vec<HostCachedImageView>,
}

/// A catalog image a host keeps downloaded, and what of it is there.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostCachedImageView {
    pub image_id: Uuid,
    /// The image's catalog slug; empty for an image the catalog does not
    /// know.
    pub slug: String,
    pub state: ImageCacheState,
    pub size_bytes: Option<u64>,
    /// What has arrived of a download under way.
    pub downloaded_bytes: u64,
    /// Why the image is left out, what its download waits for, or what
    /// failed last.
    pub reason: Option<String>,
    /// The label (`YYYYMMDD-N`) of the image's build this entry is, where
    /// the host's agent names it; a host keeps the previous build of an
    /// image until the current one is cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
}

/// One accepted revision of a host's capacity profile: the CPU limit per NUMA
/// node and the NUMA nodes. RAM and root storage per logical CPU stay as enrolled.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostCapacityRevisionView {
    pub revision: u32,
    pub accepted_at: DateTime<Utc>,
    /// Why the capacity was raised; absent for the enrollment's.
    pub reason: Option<String>,
    pub cpu_core_limit_per_numa_node: u32,
    pub allowed_numa_nodes: Vec<u32>,
    /// The revision's capacity profiles, the primary first (item 257d);
    /// empty for a revision of before the profiles, and from a backend of
    /// before.
    #[serde(default)]
    pub profiles: Vec<HostCapacityRevisionProfileView>,
}

/// One live capacity profile of a host in its detail view (item 257d): its
/// root pool, the disk it gives a VM per logical CPU, the sizes it leaves
/// out and what it earns.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderCapacityProfileView {
    /// The root pool's external ID.
    pub root_pool: String,
    pub primary: bool,
    pub root_storage_bytes_per_cpu_core: u64,
    /// The host-wide limit of this profile, in logical CPUs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_cpu_limit: Option<u32>,
    /// As the detail's `sizes_below_minimum_memory` and
    /// `sizes_below_minimum_disk`, with this profile's disk.
    #[serde(default)]
    pub sizes_below_minimum_memory: Vec<HostSizeView>,
    #[serde(default)]
    pub sizes_below_minimum_disk: Vec<HostSizeView>,
    /// As [`CapacityProfilePricingView`]; none while the profile is unpriced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_earnings: Option<ComputeEarnings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_host_earnings_microusd_per_month: Option<u64>,
}

/// A capacity profile's disk and CPU limit in a revision of the host's capacity.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostCapacityRevisionProfileView {
    pub root_pool: String,
    pub root_storage_bytes_per_cpu_core: u64,
    /// The host-wide limit of this profile, in logical CPUs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_cpu_limit: Option<u32>,
}

/// A size of VM a host's capacity profile yields. Its tier and vCPUs do
/// not name it alone: two sizes may have the same, one with more memory and
/// disk.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostSizeView {
    pub cpu_tier: CpuTier,
    pub vcpu_count: u32,
    pub memory_bytes: u64,
    /// 0 from a backend of before.
    #[serde(default)]
    pub root_disk_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderHostHeartbeatView {
    pub observed_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub health: String,
    pub agent_version: String,
    pub agent_uptime_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderHostHardwareView {
    pub cpu_architecture: Option<String>,
    pub cpu_vendor: Option<String>,
    pub cpu_model: Option<String>,
    pub socket_count: Option<u32>,
    pub physical_core_count: Option<u32>,
    pub logical_thread_count: Option<u32>,
    /// The host's own CPU score; none until it has run the suite, and absent from older backends.
    #[serde(default)]
    pub cpu_score: Option<CpuBenchmarkView>,
    /// The memory modules of the host's last inventory; absent from older backends.
    #[serde(default)]
    pub memory_devices: Vec<crate::hypervisor::MemoryDevice>,
}

/// One NUMA node's saleable capacity and what rentals hold of it. CPU is
/// in thousandths of a logical CPU; memory excludes the host reservation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderHostNumaNodeView {
    pub node_index: u32,
    pub enabled: bool,
    pub physical_core_count: u32,
    pub logical_thread_count: u32,
    pub memory_bytes: u64,
    pub host_reserved_memory_bytes: u64,
    /// The nominal RAM the node sells to guests, which the rentals'
    /// `allocated_memory_bytes` count against: what the host does not keep
    /// (`memory_bytes` less `host_reserved_memory_bytes`) less the 0.5 % of
    /// it the VMs' memory-dependent overhead takes. 0 from a backend of
    /// before.
    #[serde(default)]
    pub guest_memory_bytes: u64,
    pub cpu_capacity_millis: u64,
    pub allocated_cpu_millis: u64,
    pub allocated_memory_bytes: u64,
    /// The maximum instances, VMs and containers together, on the node:
    /// no more than 16 per logical CPU for metadata sizing, or four
    /// per logical CPU in older responses.
    #[serde(default)]
    pub instance_limit: u32,
    /// The rentals on the node; no more than `instance_limit`.
    pub allocated_instances: u32,
}

/// One storage pool's saleable capacity and what holds room in it: the
/// rentals' disks and the scratch of their backups in progress in a root
/// pool, the artifacts of local backups in a backup pool.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderHostStoragePoolView {
    pub external_id: String,
    pub kind: String,
    pub backend: StorageBackend,
    pub enabled: bool,
    pub capacity_bytes: u64,
    pub host_reserved_bytes: u64,
    pub allocated_bytes: u64,
    pub software_raid_levels: Vec<String>,
    /// The levels of the arrays of hardware RAID controllers below the
    /// pool, as in an offering.
    #[serde(default)]
    pub hardware_raid_levels: Vec<String>,
    pub backing_devices: Vec<StorageDeviceInventory>,
    /// Whether the pool sits on rotating disks, as the host's agent reports: a backup pool on them
    /// works on one local backup or restore at a time. Absent when the agent does not say, and from
    /// older backends.
    #[serde(default)]
    pub rotational: Option<bool>,
}

/// The shared store's capacity and this host's access to it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderHostBackupStoreView {
    pub id: String,
    pub kind: ProviderHostBackupStoreKind,
    pub used_bytes: u64,
    pub capacity_bytes: u64,
    pub available: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderHostBackupStoreKind {
    S3,
    Sftp,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostRetirementNoticeView {
    pub notice_id: Uuid,
    pub notice_created_at: DateTime<Utc>,
    pub deadline: DateTime<Utc>,
    pub state: HostRetirementState,
    pub affected_instance_count: u32,
    pub pending_instance_count: u32,
    pub action_required_instance_count: u32,
    pub last_error: Option<String>,
    pub reason: Option<String>,
    pub emergency: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRetirementState {
    Scheduled,
    Terminating,
    ActionRequired,
    Completed,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum CloudIpPoolScope {
    Host,
    Account,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

/// Where a cloud address stands with its one-time check. Only a verified
/// address is ever assigned to a rental.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudIpVerification {
    /// Waiting to be checked through a host of its pool.
    Pending,
    /// A check holds it now, so no rental gets it meanwhile.
    Checking,
    /// Answered through `verified_host_id`.
    Verified,
    /// Did not answer; `verification_error` says how. It stays unassigned
    /// until the provider asks for another check and that one verifies it.
    Failed,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CloudIpAddressView {
    pub address_id: Uuid,
    pub address: String,
    pub gateway: Option<String>,
    pub prefix_length: u8,
    pub mac_address: Option<String>,
    pub status: String,
    pub verification: CloudIpVerification,
    pub verified_at: Option<DateTime<Utc>>,
    pub verified_host_id: Option<Uuid>,
    pub verification_error: Option<String>,
    /// When a check last finished with a result for this address.
    pub checked_at: Option<DateTime<Utc>>,
    /// While the address rests after its last rental, which it does for
    /// `cloud_ip_release_grace_seconds` after a rental that was reached at
    /// it: when it may go to a rental again. No rental gets it before.
    #[serde(default)]
    pub available_at: Option<DateTime<Utc>>,
    /// The provider's rental holding this address, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rental: Option<CloudIpAddressRentalView>,
    pub created_at: DateTime<Utc>,
}

/// The rental holding an address and the host serving the rental.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CloudIpAddressRentalView {
    pub instance_id: Uuid,
    pub host_id: Uuid,
    /// The rental's name or hostname, if it has one.
    pub name: String,
    /// `vm`, `container` or `session_pool`; empty from an older backend.
    #[serde(default)]
    pub kind: String,
}

/// A pool's addresses counted, all of them, whichever an answer lists.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CloudIpAddressCounts {
    /// Every address, removed ones too.
    pub total: u32,
    /// Those not removed.
    pub live: u32,
    /// Those a check verified.
    pub verified: u32,
    /// Those not removed whose check is still to come or runs.
    pub unchecked: u32,
    /// Those not removed whose last check failed.
    pub failed: u32,
    /// Those a rental holds or is being created with.
    pub in_use: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CloudIpPoolView {
    pub pool_id: Uuid,
    pub label: String,
    pub scope: CloudIpPoolScope,
    pub host_ids: Vec<Uuid>,
    /// Its addresses by address: every one, or the window a read asked
    /// for (`GET /v1/provider/ip-pools/{id}` with `after` and `limit`), or
    /// none (`GET /v1/provider/ip-pools?addresses=false`).
    pub addresses: Vec<CloudIpAddressView>,
    pub address_counts: CloudIpAddressCounts,
    /// Every host of the pool is retired and no rental or running check
    /// holds one of its addresses, so it can never admit a rental again and
    /// may be deleted to add its addresses to another pool.
    pub can_delete: bool,
    pub created_at: DateTime<Utc>,
    /// Set only in the answer to the pool's deletion; listings leave deleted
    /// pools out.
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCloudIpPoolRequest {
    pub label: String,
    #[serde(deserialize_with = "known")]
    pub scope: CloudIpPoolScope,
    pub host_ids: Vec<Uuid>,
}

/// Hand the pool of a retired host to the host that takes its place.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HandOverCloudIpPoolRequest {
    /// The host that gets the pool: one of the provider's cloud-routed
    /// hosts in the retired host's location.
    pub host_id: Uuid,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CloudIpAddressInput {
    pub address: String,
    pub gateway: Option<String>,
    pub prefix_length: u8,
    pub mac_address: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddCloudIpAddressesRequest {
    pub addresses: Vec<CloudIpAddressInput>,
}

/// Every backup destination has a byte-metered creation charge, which the
/// request consents to with the charge it accepted (`accepted_charge`). A
/// request signed with the account key by a `ghost` before 1.9.0 carries the
/// billing key's signature (`billing_authorization`) instead, never both.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBackupRequest {
    #[serde(deserialize_with = "known")]
    pub destination: BackupDestinationKind,
    /// Unpadded base64url RFC 9180 X25519 public key, the seed's recovery
    /// key, so local and hosted artifacts share one portable encrypted
    /// format. A signed request carries it; for a website session, which
    /// leaves it out, the backend takes the account's current one.
    pub recipient_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_authorization: Option<BillingAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_charge: Option<AcceptedCharge>,
}

/// Every backup destination has a byte-metered restore charge, which the
/// request consents to as [`CreateBackupRequest`] does.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreBackupRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_authorization: Option<BillingAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_charge: Option<AcceptedCharge>,
    /// Consent to the backup of the instance's disk that an in-place
    /// restore over an older instance takes first, as
    /// [`ReinstallInstanceRequest::accept_forced_backup`]. A restore from a
    /// backup of the instance taken within
    /// [`DeletionSafetyView::restore_without_backup_days`] takes none.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_forced_backup: bool,
    /// The caller can authorize a local restore with its recovery key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supports_key_rewrap: bool,
}

/// A download of a hosted backup, which costs what its restore costs and
/// is consented to as a restore is ([`RestoreBackupRequest`]), with the
/// charge it accepted; an older `ghost` signs `download_backup` with the
/// billing key instead.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadBackupRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_authorization: Option<BillingAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_charge: Option<AcceptedCharge>,
}

/// A hosted backup's download link (`DownloadBackup`): a presigned URL of
/// the object as it is stored, encrypted, which takes ranges and any number
/// of requests until it expires, and the key file that decrypting it needs.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BackupDownloadView {
    /// The link's record, which its charge names.
    pub download_id: Uuid,
    pub url: String,
    pub expires_at: DateTime<Utc>,
    /// The object's entity tag, which a resumed download may send as
    /// `If-Match`.
    pub etag: String,
    /// What the link cost.
    pub charged_microusd: u64,
    /// What `ghost backup decrypt` reads beside the file, offline.
    pub key: BackupKeyFile,
}

/// The key file of a downloaded backup (`<file>.key.json`): which backup
/// the file is and what it must be, and its data key as the backup stores
/// it, wrapped to the account's recovery key, which only the account's seed
/// opens. It holds nothing that decrypts the backup without the seed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupKeyFile {
    /// [`BACKUP_KEY_FILE_FORMAT`].
    pub format: String,
    pub backup_id: Uuid,
    /// The instance the backup was taken of, which the wrapped key is
    /// bound to.
    pub instance_id: Uuid,
    /// The size of the backed-up disk, which the decrypted image has.
    pub disk_bytes: u64,
    /// The size of the encrypted file.
    pub size_bytes: u64,
    /// The encrypted file's SHA-256, lowercase hex.
    pub sha256: String,
    /// Unpadded base64url SHA-256 of the recovery public key the data key
    /// is wrapped to.
    pub recipient_key_fingerprint: String,
    /// Unpadded base64url HPKE-wrapped data key, as the file's header
    /// holds it.
    pub wrapped_data_key: String,
    /// The epoch of the account's key set whose recovery key that is: 1 for
    /// the first account key, one more for each move to a new one. None
    /// when the account no longer lists it.
    pub recovery_key_epoch: Option<u64>,
}

/// The format of a [`BackupKeyFile`].
pub const BACKUP_KEY_FILE_FORMAT: &str = "ghostrack-backup-key-v1";

/// While a backup's newest download link works this long or more, the
/// backend sells no other (`download_link_active`); once less is left, a
/// new one may be bought, which works 24 hours (item 285).
pub const BACKUP_DOWNLOAD_RENEWAL: std::time::Duration = std::time::Duration::from_hours(12);

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BillingAuthorization {
    /// The creation of a backup signs the runtime configuration's revision,
    /// and a restore the revision recorded with the backup.
    pub pricing_revision: u64,
    pub maximum_charge_microusd: u64,
    /// Unpadded base64url Ed25519 signature by the account billing key.
    pub signature: String,
}

/// The charge of a paid backup operation as the request accepted it: the
/// pricing revision and the most it costs, as they were shown. The backend
/// refuses the operation when the prices changed since or the operation
/// costs more, and records the consent with the charge: the account key
/// that signed the request, or the website session.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedCharge {
    /// The creation of a backup accepts the runtime configuration's
    /// revision, and a restore the revision recorded with the backup.
    pub pricing_revision: u64,
    pub maximum_charge_microusd: u64,
}

/// What one kind of backup costs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupPrices {
    pub creation_charge_microusd_per_gib: u64,
    pub restore_charge_microusd_per_gib: u64,
    pub storage_charge_microusd_per_gib_month: u64,
}

/// The platform's backup prices, the same on every host. The creation of a
/// backup costs what is in effect when the backup is made, and the backup
/// keeps the restore and storage prices of that moment for its life.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BackupPricingView {
    /// The runtime configuration's revision, which the creation of a backup
    /// signs.
    pub pricing_revision: u64,
    /// A backup stored off its host, in the platform's object storage.
    pub hosted: BackupPrices,
    /// A backup stored on its instance's host, whose provider earns it.
    pub local: BackupPrices,
    pub billing_unit_bytes: u64,
    /// A backup is admitted while the balance, with the renter's credit at the provider for a local
    /// one and a live trial's credit, covers the creation of a backup as large as the volume and
    /// this much more: the protected balance. This read is public, so it is the platform's default;
    /// `GetAccountBalance` has the account's own. Installed clients decode it.
    pub balance_margin_microusd: u64,
}

/// The platform's own prices that the renting flow does not show, for the
/// docs and `ghost` (`GetPlatformPricing`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PlatformPricingView {
    /// What the host mesh's traffic costs.
    pub mesh: MeshPricesView,
}

/// What a home instance pays per TB it sends over the host mesh, to the platform over an internet
/// link (WAN mesh) and to its host's provider over a LAN link (LAN mesh); what it receives is free,
/// and so is what a cloud instance sends it beyond its own traffic price.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MeshPricesView {
    /// The WAN mesh price in effect.
    pub wan_mesh_microusd_per_tib: u64,
    /// The LAN mesh price in effect.
    pub lan_mesh_microusd_per_tib: u64,
    /// The changes announced and still to come, the soonest first: a raise
    /// takes effect 90 days after its notice.
    #[serde(default)]
    pub changes: Vec<MeshPriceChangeView>,
}

/// A path of the host mesh's traffic.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshPath {
    /// An internet link.
    WanMesh,
    /// A LAN link.
    LanMesh,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// A mesh price change announced and still to come.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MeshPriceChangeView {
    pub path: MeshPath,
    pub microusd_per_tib: u64,
    pub announced_at: DateTime<Utc>,
    pub effective_at: DateTime<Utc>,
}

/// The query of `GET /v1/instances/{id}/mesh-usage`
/// (`GetInstanceMeshUsage`), each field a parameter of its name: a page of
/// a home instance's host mesh traffic over one path at a resolution. The
/// backend ignores a parameter it does not know and refuses a value it
/// cannot read (400, `invalid_query`); serialized, absent fields are left
/// out, in the order of the fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct MeshUsageQuery {
    /// `wan_mesh` (the default: internet links) or `lan_mesh`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `15m` (the default), `daily` or `monthly`, in UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    /// Where the page starts: the `next_cursor` of the page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// How many, 1 to 200; 50 by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Where a link of the host mesh carries an instance's traffic now
/// ([`InstanceMeshLinkView::state`]).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshLinkState {
    /// Over the mesh: both hosts find each other up and send through it.
    OnMesh,
    /// Back on the gateways: the link is down, or not switched on yet.
    Gateways,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// Why an instance has no link of the host mesh
/// ([`InstanceMeshView::no_link_reason`]).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshNoLinkReason {
    /// The host mesh is switched off on the platform.
    MeshOff,
    /// No instance the mesh would reach: none of the account's on another
    /// host it links, and no LAN neighbour.
    NoPeer,
    /// The instance's home host is behind a NAT the mesh cannot get
    /// through to another home host (it maps each destination apart, or is
    /// not known yet); its traffic keeps the gateways.
    HostNat,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// What a link carried in one period: the bytes the instance sent over it
/// (billed at the link's price; a cloud instance's in its usual traffic)
/// and received (free).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct MeshTrafficView {
    pub sent_bytes: u64,
    pub received_bytes: u64,
}

/// One link of the host mesh an instance is part of: another instance its traffic reaches over a
/// link between their hosts.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceMeshLinkView {
    /// A LAN link, or one across the internet.
    pub kind: LanLinkKind,
    /// The other end when it is the renter's own instance; none for
    /// another customer's, which is never named.
    #[serde(default)]
    pub peer_instance_id: Option<Uuid>,
    /// The renter's own instance's name; none for another customer's.
    #[serde(default)]
    pub peer_name: Option<String>,
    /// The external peer's current public address, without its identity.
    #[serde(default)]
    pub peer_public_ipv4: Option<String>,
    /// One for an active external peer; zero for the renter's own instance.
    /// Older servers may aggregate several external peers in one row.
    #[serde(default)]
    pub other_customers: u32,
    pub state: MeshLinkState,
    /// Since when the link is in its state; none when unknown.
    #[serde(default)]
    pub state_since: Option<DateTime<Utc>>,
    /// Since when the two hosts have this link.
    pub linked_since: DateTime<Utc>,
    /// What it carried this UTC month, today (UTC) and in the last 15
    /// minutes billed ([`InstanceMeshView::quarter_started_at`]).
    #[serde(default)]
    pub month: MeshTrafficView,
    #[serde(default)]
    pub day: MeshTrafficView,
    #[serde(default)]
    pub quarter: MeshTrafficView,
}

/// An instance's links of the host mesh (`GetInstanceMesh`): one per
/// instance its traffic reaches over a link the mesh bills over, another
/// customer's identified only by public address when traffic is nonzero,
/// with what each carried. Only the links the bill counts are listed, so the traffic is
/// the bill's.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceMeshView {
    pub instance_id: Uuid,
    /// Whether the host mesh is switched on.
    pub mesh_enabled: bool,
    #[serde(default)]
    pub links: Vec<InstanceMeshLinkView>,
    /// More than 1,024 active external peers were available; own peers remain.
    #[serde(default)]
    pub other_peers_truncated: bool,
    /// Why there is no link, when there is none.
    #[serde(default)]
    pub no_link_reason: Option<MeshNoLinkReason>,
    /// The periods of the links' traffic: this UTC month's start, today's,
    /// and the last 15 minutes billed (none before the instance's first).
    pub month_started_at: DateTime<Utc>,
    pub day_started_at: DateTime<Utc>,
    #[serde(default)]
    pub quarter_started_at: Option<DateTime<Utc>>,
    /// The prices of what it sends, per TB: over an internet link and over
    /// a LAN link (a home instance's; a cloud instance's is its own traffic
    /// price).
    pub prices: MeshPricesView,
    /// The LAN mesh ([`LanMeshView`]) the instance's host is in now, whose
    /// capacity the catalog lists with `lan_mesh`; none otherwise and from
    /// older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_mesh_id: Option<Uuid>,
}

/// A LAN mesh: the home hosts on one local network, of any providers,
/// that reach each other directly, between whose instances traffic is
/// billed at the LAN mesh price (`GET /v1/catalog/lan-meshes/{id}`). Its
/// ID stays the same for good; the hosts in it are those now.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LanMeshView {
    pub id: Uuid,
    /// How many hosts are in it now (0 when none is).
    #[serde(default)]
    pub members: u32,
    /// The providers of those hosts, by name.
    #[serde(default)]
    pub providers: Vec<LanMeshProviderView>,
    /// The location codes of those hosts, sorted.
    #[serde(default)]
    pub locations: Vec<String>,
    /// What traffic between instances in it costs per TB sent, now.
    #[serde(default)]
    pub lan_mesh_microusd_per_tib: u64,
}

/// The hosts that can take a copy of an instance or of a local backup now
/// (`ListInstanceMeshHosts`, `ListBackupMeshHosts`, item 295a): for an
/// instance its own host first when its agent clones there (item 317a,
/// [`MeshHostView::same_host`]), then the other hosts of its host's LAN
/// mesh, of any provider, with a proven LAN link to it and an agent that
/// copies, then the other hosts that can link with it over the internet
/// (item 311), by provider and location ([`MeshHostView::path`]). Whether
/// one has room for the new instance is the offering's.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct MeshHostsView {
    #[serde(default)]
    pub hosts: Vec<MeshHostView>,
}

/// A host of [`MeshHostsView`].
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MeshHostView {
    pub host_id: Uuid,
    #[serde(default)]
    pub provider_name: String,
    /// Its location code.
    #[serde(default)]
    pub location: String,
    /// Whether it is the instance's own host, which a clone copies the
    /// disk on (item 317a): listed first. A move never goes there. False
    /// from a backend before it.
    #[serde(default)]
    pub same_host: bool,
    /// The way a copy to it travels (item 311): over the LAN mesh
    /// (`lan_mesh`), or over the hosts' internet mesh link (`wan_mesh`),
    /// billed at that path's price; none for the instance's own host and
    /// from a backend before it.
    #[serde(default)]
    pub path: Option<MeshPath>,
}

/// A provider with a host in a LAN mesh.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LanMeshProviderView {
    pub provider_id: Uuid,
    pub provider_name: String,
    /// Its owner's account alias, such as `gh-abcdefgh`.
    #[serde(default)]
    pub provider_alias: String,
}

/// One UTC day of a host's mesh traffic: what its instances sent and
/// received over internet (WAN) and LAN links, and what each earned its
/// provider that day.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostMeshDayView {
    pub usage_date: chrono::NaiveDate,
    pub wan_sent_bytes: u64,
    pub wan_received_bytes: u64,
    pub lan_sent_bytes: u64,
    pub lan_received_bytes: u64,
    #[serde(default)]
    pub wan_earned_microusd: u64,
    pub lan_earned_microusd: u64,
}

/// How many of a host's links are of a kind and in a state.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostMeshLinkCountView {
    pub kind: LanLinkKind,
    pub state: LanLinkState,
    pub count: u32,
}

/// A host's mesh summary (`GetProviderHostMesh`): its days of the last 30
/// with traffic or earnings, newest first, and its links by kind and state.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostMeshPeerView {
    pub peer_host_id: Option<Uuid>,
    pub peer_host_label: Option<String>,
    pub peer_public_ipv4: Option<String>,
    pub kind: LanLinkKind,
    pub state: LanLinkState,
    pub linked_since: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostMeshView {
    pub host_id: Uuid,
    #[serde(default)]
    pub days: Vec<HostMeshDayView>,
    #[serde(default)]
    pub links: Vec<HostMeshLinkCountView>,
    #[serde(default)]
    pub peer_links: Vec<HostMeshPeerView>,
    #[serde(default)]
    pub peer_links_truncated: bool,
}

/// One host's mesh over the last 30 days, summed
/// ([`ProviderMeshView::hosts`]).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderHostMeshView {
    pub host_id: Uuid,
    pub host_label: String,
    pub wan_sent_bytes: u64,
    pub wan_received_bytes: u64,
    pub lan_sent_bytes: u64,
    pub lan_received_bytes: u64,
    #[serde(default)]
    pub wan_earned_microusd: u64,
    pub lan_earned_microusd: u64,
    /// Its links over the internet and over a LAN, of any state.
    pub internet_links: u32,
    pub lan_links: u32,
}

/// The provider's hosts' mesh over the last 30 days, per host
/// (`ListProviderMesh`): those with traffic, earnings or a link, by label.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderMeshView {
    /// The first day summed (UTC); today is the last.
    pub since: chrono::NaiveDate,
    #[serde(default)]
    pub hosts: Vec<ProviderHostMeshView>,
}

impl BackupPricingView {
    /// What a backup of `destination` costs; nothing for a destination of
    /// a newer release.
    #[must_use]
    pub const fn prices(&self, destination: BackupDestinationKind) -> Option<BackupPrices> {
        match destination {
            BackupDestinationKind::Local => Some(self.local),
            BackupDestinationKind::GigahostS3 => Some(self.hosted),
            BackupDestinationKind::Unknown => None,
        }
    }
}

pub const BACKUP_BILLING_UNIT_BYTES: u64 = 1024 * 1024;

/// Return `(billable_mebibytes, charge_microusd)` using MiB/GiB and rounding a
/// non-empty byte count and its final micro-USD charge upward.
pub fn backup_byte_charge(bytes: u64, price_microusd_per_gib: u64) -> Option<(u64, u64)> {
    if bytes == 0 || price_microusd_per_gib == 0 {
        return None;
    }
    let mebibytes = bytes.div_ceil(BACKUP_BILLING_UNIT_BYTES);
    let numerator = mebibytes.checked_mul(price_microusd_per_gib)?;
    Some((mebibytes, numerator.div_ceil(1024)))
}

/// The bytes a traffic price is for: a TB of 10^12 bytes (item 461). The
/// price fields keep their older `_per_tib` names, but every one of them is
/// a price per TB.
pub const TRAFFIC_PRICE_UNIT_BYTES: u64 = 1_000_000_000_000;

/// What `bytes` of traffic cost at `price_microusd_per_tib` micro-USD per TB
/// ([`TRAFFIC_PRICE_UNIT_BYTES`]), rounded down and capped at `u64::MAX`.
#[must_use]
pub fn traffic_charge(bytes: u64, price_microusd_per_tib: u64) -> u64 {
    let charge = u128::from(bytes) * u128::from(price_microusd_per_tib)
        / u128::from(TRAFFIC_PRICE_UNIT_BYTES);
    u64::try_from(charge).unwrap_or(u64::MAX)
}

/// The decimal units of [`traffic_bytes_parts`], by their power of 1000.
pub const TRAFFIC_BYTE_UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];

/// An amount of traffic in the largest decimal unit it fills, to at most a
/// tenth, as billing screens show it: `("1.5", "TB")`, `("512", "B")`. As
/// for binary sizes, the unit is chosen before rounding, so 999,999 bytes
/// are `1000 KB`. Sizes of disks, memory and backups stay binary.
#[must_use]
pub fn traffic_bytes_parts(bytes: impl Into<u128>) -> (String, &'static str) {
    let value: u128 = bytes.into();
    let mut unit = 1_u128;
    let mut index = 0;
    while index + 1 < TRAFFIC_BYTE_UNITS.len() && value >= unit * 1000 {
        unit *= 1000;
        index += 1;
    }
    if index == 0 {
        return (value.to_string(), TRAFFIC_BYTE_UNITS[0]);
    }
    // Whole units and the rounded tenths apart, so no count overflows.
    let tenths = (value % unit * 10 + unit / 2) / unit;
    let whole = value / unit + tenths / 10;
    let number = match tenths % 10 {
        0 => whole.to_string(),
        tenth => format!("{whole}.{tenth}"),
    };
    (number, TRAFFIC_BYTE_UNITS[index])
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeBackupRestoreRequest {
    /// Unpadded base64url SHA-256 of the job-bound destination public key.
    pub destination_key_fingerprint: String,
    /// Unpadded base64url HPKE encapsulated key plus encrypted backup data key.
    pub destination_wrapped_data_key: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupDestinationKind {
    Local,
    GigahostS3,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupPurpose {
    Regular,
    /// Automatic encrypted restoration source created before an
    /// insufficient-funds VM deletion.
    FinalRecovery,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BackupView {
    pub backup_id: Uuid,
    pub instance_id: Uuid,
    pub destination: BackupDestinationKind,
    pub status: BackupState,
    pub purpose: BackupPurpose,
    /// Present for a final recovery backup and stable after its VM is deleted.
    pub funding_lifecycle_id: Option<Uuid>,
    pub size_bytes: Option<u64>,
    /// Immutable restore terms recorded when this backup was created.
    pub restore_pricing_revision: u64,
    pub restore_charge_microusd_per_gib: u64,
    /// Immutable retained-storage rate recorded when this backup was created.
    pub storage_charge_microusd_per_gib_month: u64,
    /// What keeping the backup costs a month at that rate for its size, as
    /// storage is charged: its size in whole MiB, times the rate per GiB,
    /// over 1024, rounded up. None until its size is known, and from older
    /// backends. A deleted or lost backup is no longer charged: this stays
    /// what keeping it cost, which the account's list sorts it by
    /// (`sort=cost`), and the website and the CLI show no cost for it.
    #[serde(default)]
    pub storage_cost_microusd_per_month: Option<u64>,
    /// Unpadded base64url SHA-256 fingerprint of the backup recovery key.
    pub recipient_key_fingerprint: Option<String>,
    /// Unpadded base64url HPKE-wrapped per-backup data key.
    pub wrapped_data_key: Option<String>,
    /// A local backup needs the renter to rewrap its data key for this restore.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restore_key_rewrap_required: bool,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    /// The host a local backup is stored on, which an instance created from
    /// it must be placed on. Absent for a hosted backup.
    #[serde(default)]
    pub host_id: Option<Uuid>,
    /// The location of a local backup's host. Absent for a hosted backup.
    #[serde(default)]
    pub location: Option<String>,
    /// The backed-up root disk's size: the smallest root a restore into an
    /// existing instance needs, and a new instance from this backup unless
    /// [`Self::copy_minimum_disk_bytes`] names less.
    #[serde(default)]
    pub disk_bytes: Option<u64>,
    /// The smallest disk a new instance from this backup can have, where
    /// its host can shrink the copy: what its data and its image need. None
    /// where it needs [`Self::disk_bytes`], and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_minimum_disk_bytes: Option<u64>,
    /// The firmware the backed-up system boots with.
    #[serde(default)]
    pub firmware: Option<GuestFirmware>,
    /// The catalog image of the instance when the backup was taken.
    #[serde(default)]
    pub image_id: Option<Uuid>,
    #[serde(default)]
    pub image_slug: Option<String>,
    #[serde(default)]
    pub image_name: Option<String>,
    /// The hostname of the instance when the backup was taken.
    #[serde(default)]
    pub hostname: Option<String>,
    /// The hostname and state of the instance the backup was taken of now.
    #[serde(default)]
    pub instance_hostname: Option<String>,
    /// The name of the instance the backup was taken of now
    /// ([`InstanceView::name`]). Absent from older backends.
    #[serde(default)]
    pub instance_name: Option<String>,
    #[serde(default)]
    pub instance_state: Option<InstanceState>,
    /// Set while the backup cannot be restored because the pool of its host
    /// that holds its artifact is missing, from the inventory that dropped
    /// the pool until the host has verified the artifact after the pool's
    /// return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<BackupUnavailabilityView>,
    /// When the backup was marked lost: its artifact was gone when its pool
    /// returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_at: Option<DateTime<Utc>>,
    /// What the backed-up instance was: a VM or a container instance, and so what a restore or a
    /// new instance from the backup is. A VM from older backends.
    #[serde(default)]
    pub kind: InstanceKind,
    /// What a container instance ran when its backup was taken, which a
    /// new instance from the backup runs; absent for a VM's backup. Its
    /// environment is never shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<BackupContainerView>,
    /// The schedule's rule that made the backup; absent for a backup made by hand, and from older
    /// backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<BackupScheduleOriginView>,
    /// Until when the renter cannot delete the backup: one taken before a
    /// reinstall or an in-place restore of an older instance (item 267).
    /// The platform's deletions (an exhausted balance, the account's
    /// closing, a host's retirement) do not wait. Absent once the lock has
    /// ended, for every other backup, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<DateTime<Utc>>,
    /// A hosted backup's newest download link while it works, as its
    /// purchase answered it: the same URL, expiry, charge and key file
    /// (item 285). Only the backup's own read (`GetBackup`) answers it;
    /// absent from lists, for a deleted backup, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<BackupDownloadView>,
    /// A local backup of a host declared lost: until when its provider can
    /// recover it as a hosted backup (item 322). It cannot be restored
    /// meanwhile. Absent for every other backup, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recover_until: Option<DateTime<Utc>>,
    /// A hosted backup recovered from a lost host: when it is deleted
    /// unless the renter keeps it (`KeepBackup`). Absent once kept, for
    /// every other backup, and from older backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// The rule of an instance's schedule a backup was made by.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupScheduleOriginView {
    pub rule_id: Uuid,
    pub frequency: BackupScheduleFrequency,
    /// Whether the rule has been removed from the schedule since: its
    /// backups are then never deleted by the schedule.
    #[serde(default)]
    pub removed: bool,
}

/// How often a rule of a backup schedule makes a backup.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupScheduleFrequency {
    Daily,
    Weekly,
    Monthly,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// The most rules an instance's backup schedule has.
pub const MAXIMUM_BACKUP_SCHEDULE_RULES: usize = 4;

/// The latest day of the month a monthly rule may name, so every month has
/// it.
pub const LATEST_BACKUP_SCHEDULE_DAY: u8 = 28;

/// One rule of an instance's backup schedule, as it is set: where its
/// backups go, how often and when (in UTC) they are made, and how many of
/// them are kept. A weekly rule names its weekday (0 is Sunday) and only a
/// weekly one; a monthly rule its day of the month (1 to 28) and only a
/// monthly one. Each backup starts within the hour after the time, at an
/// offset that is the same for every rule of the instance.
///
/// A rule with an `id` (a live rule's `rule_id`, as the schedule's read
/// answers it) changes that rule in place: its frequency, time, day and
/// keep may change, its destination may not, and it keeps its backups. A
/// rule without one is a new rule.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackupScheduleRuleInput {
    /// The live rule this one changes; none for a new rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    #[serde(deserialize_with = "known")]
    pub destination: BackupDestinationKind,
    #[serde(deserialize_with = "known")]
    pub frequency: BackupScheduleFrequency,
    /// The time of day in UTC, in minutes after midnight: 0 to 1439.
    pub minute_of_day: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekday: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub day_of_month: Option<u8>,
    /// How many of the rule's backups to keep: once a new one has
    /// completed, the oldest beyond this are deleted.
    pub keep: u32,
}

/// Replace an instance's backup schedule (`SetBackupSchedule`): at most
/// [`MAXIMUM_BACKUP_SCHEDULE_RULES`] rules, whose keeps, with one more for
/// each rule, together fit the account's backups-per-instance limit; none
/// clears it. A rule naming a live rule's `id` changes that rule and keeps
/// its backups (a lower keep deletes its oldest beyond the new keep, as a
/// completed run does); a rule without one is new; the live rules the
/// request does not name are removed, and their backups stay until
/// deleted by hand.
/// Setting a schedule is the renter's consent to each run's charge, at the
/// prices in force when it runs.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetBackupScheduleRequest {
    pub rules: Vec<BackupScheduleRuleInput>,
}

/// What a scheduled run did.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupScheduleRunResult {
    /// The run made its backup (`last_backup_id`), whose state says how
    /// it went.
    Created,
    /// The balance could not pay the run, which was skipped; the renter
    /// was notified.
    SkippedBalance,
    /// A limit or the instance's state refused the run, which was skipped;
    /// the message says why.
    Skipped,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// One live rule of an instance's backup schedule.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BackupScheduleRuleView {
    pub rule_id: Uuid,
    pub destination: BackupDestinationKind,
    pub frequency: BackupScheduleFrequency,
    pub minute_of_day: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekday: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub day_of_month: Option<u8>,
    pub keep: u32,
    pub created_at: DateTime<Utc>,
    /// When the rule's next backup starts: its next time after the last
    /// run, plus the instance's offset within the hour.
    pub next_run_at: DateTime<Utc>,
    #[serde(default)]
    pub last_run_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_result: Option<BackupScheduleRunResult>,
    /// Why the last run was skipped, in the API's words.
    #[serde(default)]
    pub last_message: Option<String>,
    /// The backup the last run that made one made, and its state now.
    #[serde(default)]
    pub last_backup_id: Option<Uuid>,
    #[serde(default)]
    pub last_backup_status: Option<BackupState>,
    /// The rule's backups that hold storage now (neither failed nor
    /// deleted).
    #[serde(default)]
    pub backup_count: u32,
    /// Of those, the completed ones (available, or being restored from),
    /// which its keep counts: any beyond the keep are its oldest, which
    /// the scheduler deletes within a minute or so, after a lower keep or
    /// once a new backup has completed. A change that lowers the keep
    /// deletes `min(completed_count, keep) - new keep` of them.
    #[serde(default)]
    pub completed_count: u32,
}

/// A rule removed from an instance's backup schedule, and how many of its
/// backups stay: the schedule never deletes them.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RemovedBackupScheduleRuleView {
    pub rule_id: Uuid,
    pub destination: BackupDestinationKind,
    pub frequency: BackupScheduleFrequency,
    pub keep: u32,
    pub removed_at: DateTime<Utc>,
    /// Its backups that hold storage (neither failed nor deleted).
    pub backups_kept: u32,
}

/// An instance's backup schedule (`GetBackupSchedule`, and the answer of
/// `SetBackupSchedule`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BackupScheduleView {
    pub instance_id: Uuid,
    /// The live rules, in the order they were made.
    pub rules: Vec<BackupScheduleRuleView>,
    /// The removed rules whose backups stay: in the answer to a change,
    /// those it removed; in a read, those of the latest removed that keep
    /// some.
    #[serde(default)]
    pub removed: Vec<RemovedBackupScheduleRuleView>,
    /// The account's backups-per-instance limit, which the rules' keeps,
    /// with one more for each rule, must fit together.
    #[serde(default)]
    pub maximum_backups: u32,
}

/// One of the account's instances that has backups, as the backup list's
/// instance filter offers it (`GET /v1/backups/instances`,
/// `ListBackupInstances`): a deleted instance too, whose backups outlive
/// it, by its name and hostname as they were when it was deleted.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupInstanceView {
    pub instance_id: Uuid,
    /// The instance's name now ([`InstanceView::name`]).
    pub name: String,
    pub hostname: String,
    pub state: InstanceState,
}

impl BackupInstanceView {
    /// The name the renter sees the instance by, as
    /// [`InstanceView::display_name`] gives it.
    #[must_use]
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            &self.hostname
        } else {
            &self.name
        }
    }
}

impl BackupView {
    /// The saved container runtime, with Linux controls for a VM or an older view.
    #[must_use]
    pub fn runtime(&self) -> ContainerRuntime {
        self.container
            .as_ref()
            .map_or(ContainerRuntime::Linux, |container| container.runtime)
    }
}

/// What a container instance ran when its backup was taken.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupContainerView {
    #[serde(default)]
    pub runtime: ContainerRuntime,
    /// The retained stock's memory requirement, even after catalog withdrawal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_memory_bytes: Option<u64>,
    /// The image as the instance was created with it, in its canonical
    /// form: a tag or a digest ([`ContainerInstanceView::image`]).
    pub image: String,
    /// `REGISTRY/REPOSITORY@sha256:HEX`: the digest the instance's host had
    /// pinned; absent when it never reported one.
    #[serde(default)]
    pub image_digest: Option<String>,
    /// The slug of the platform's stock image the instance ran; absent for
    /// an image of the renter's.
    #[serde(default)]
    pub stock_image: Option<String>,
    #[serde(default)]
    pub restart_policy: RestartPolicy,
    /// The renter's paths the instance kept across a redeploy, which a new
    /// instance from the backup keeps too; empty from older backends and
    /// for a backup taken before they were kept.
    #[serde(default)]
    pub volumes: Vec<String>,
}

/// Why a local backup cannot be restored now, and since when. Its storage
/// is not charged meanwhile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupUnavailabilityView {
    pub since: DateTime<Utc>,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupState {
    Queued,
    Staging,
    Uploading,
    Available,
    Restoring,
    Failed,
    Deleting,
    Deleted,
    /// A local backup whose artifact was gone when its host's backup pool
    /// came back. It cannot be restored and is no longer charged; it stays
    /// listed until its owner deletes it.
    Lost,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// A factor of 1 in basis points, used when no shared-address traffic multiplier applies.
pub const SHARED_IP_TRAFFIC_MULTIPLIER_ONE: u32 = 10_000;

const fn default_shared_ip_traffic_multiplier() -> u32 {
    SHARED_IP_TRAFFIC_MULTIPLIER_ONE
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_one_multiplier(value: &u32) -> bool {
    *value == SHARED_IP_TRAFFIC_MULTIPLIER_ONE
}

/// Move a shared instance to a gateway from GET /v1/instances/{instance_id}/gateway-options.
/// A named current location requires an exact different-priced offer or an exact offer
/// for a free replacement. The instance gets a new public address.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MoveGatewayLocationRequest {
    pub gateway_location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_option: Option<GatewayOfferSelection>,
}

/// Change a home instance's gateway tier, location, or both. For shared tiers,
/// use GET /v1/instances/{instance_id}/gateway-options. Dedicated gateway takes
/// a location with an enabled Vultr region or the one nearest to the host.
/// At the same tier and a named current location, send an exact different-priced
/// offer or an exact offer for a free replacement.
/// Every change gives the instance a new public address and costs the instance creation charge.
///
/// A cloud instance changes between its Shared IP and a Dedicated IP: `{"dedicated_ip": true}`
/// changes up, `{"tier": "shared_ip"}` changes down; it restarts with its new address.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeGatewayRequest {
    /// The tier to change to; absent keeps the instance's. A tier this
    /// release does not know is refused.
    #[serde(
        default,
        deserialize_with = "known_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub tier: Option<GatewayTier>,
    /// The location to change to; absent keeps the instance's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_location: Option<String>,
    /// For a cloud instance, an address of its own from its host, in place of its Shared IP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dedicated_ip: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_option: Option<GatewayOfferSelection>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ErrorResponse {
    pub code: String,
    pub message: String,
    /// The request's ID, which the response's `x-request-id` header names
    /// too.
    pub request_id: Option<String>,
    /// The job a 409 concerns, when there is one: the job to wait for, and
    /// retry after, for `instance_provisioning`, `instance_deleting`,
    /// `instance_failed`, `operation_in_progress` and `backup_in_progress`;
    /// the restore job for `restore_already_authorized` and
    /// `restore_offer_expired`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<Uuid>,
    /// The second step of a website login, for 401 `code_required`: the
    /// password or GitHub login was right, and the account has two-factor
    /// codes; `CodeLogin` completes it with a code, within 5 minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge: Option<String>,
    /// Until when the account checks no two-factor code, for 429
    /// `two_factor_locked`: too many wrong codes. The account key logs in
    /// meanwhile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<DateTime<Utc>>,
}

/// A component's state on the public status page, from the platform's own
/// data or an open notice of the operator's.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum ComponentState {
    Operational,
    /// Planned maintenance is in progress.
    UnderMaintenance,
    Degraded,
    PartialOutage,
    MajorOutage,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

impl ComponentState {
    /// How bad the state is, for the worst of several: operational 0,
    /// under maintenance 1, degraded 2, partial outage 3, major outage 4. A
    /// state of a newer release counts as degraded: it is not operational.
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::Operational => 0,
            Self::UnderMaintenance => 1,
            Self::Degraded | Self::Unknown => 2,
            Self::PartialOutage => 3,
            Self::MajorOutage => 4,
        }
    }

    /// The worse of the two.
    #[must_use]
    pub const fn worst(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }
}

/// What part of the platform a status component reports on.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusComponentKind {
    /// The website and the API, which serve the status page itself.
    Api,
    /// Renting at one location: its hosts.
    Rentals,
    /// The shared gateways of home rentals at one location.
    HomeGateways,
    /// Crediting MMX deposits to accounts.
    Deposits,
    /// Paying providers out.
    Payouts,
    /// The platform's backup storage, shown when a status notice names it.
    HostedBackups,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// Why deposits or payouts are not operational.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusReason {
    /// The chain has not been read for deposits for a while.
    DepositsNotScanned,
    /// Deposits that arrived are waiting to be credited, such as for an
    /// exchange rate.
    DepositsWaitingForCredit,
    /// The operator paused payouts.
    PayoutsPaused,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// Whether a status notice is about an incident or planned maintenance.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum StatusNoticeKind {
    Incident,
    Maintenance,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

/// Where a status notice stands: an incident's investigating, identified,
/// monitoring and resolved, or a planned maintenance's scheduled, in
/// progress and completed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum StatusNoticeState {
    Investigating,
    Identified,
    Monitoring,
    Resolved,
    Scheduled,
    InProgress,
    Completed,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

impl StatusNoticeState {
    /// The kind of notice the state belongs to.
    #[must_use]
    pub const fn kind(self) -> StatusNoticeKind {
        match self {
            Self::Investigating | Self::Identified | Self::Monitoring | Self::Resolved => {
                StatusNoticeKind::Incident
            }
            Self::Scheduled | Self::InProgress | Self::Completed => StatusNoticeKind::Maintenance,
            Self::Unknown => StatusNoticeKind::Unknown,
        }
    }

    /// Whether the notice is over: resolved or completed.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Resolved | Self::Completed)
    }
}

/// What the public status page shows: the overall state, every component
/// and the operator's notices. Nothing in it names a host, a provider or an
/// account.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PlatformStatusView {
    /// The worst state of any component.
    pub overall: ComponentState,
    pub components: Vec<StatusComponentView>,
    /// Open notices first, newest first, then those that ended in the last
    /// 90 days.
    pub notices: Vec<StatusNoticeView>,
    /// When the status data was calculated; responses may be 15 seconds old.
    pub generated_at: DateTime<Utc>,
}

/// One component of the status page.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StatusComponentView {
    /// Its key, which notices name: `api`, `rentals.<location>`,
    /// `home-gateways.<location>`, `deposits`, `payouts` or
    /// `hosted-backups`.
    pub component: String,
    pub kind: StatusComponentKind,
    /// The location of a rentals or home gateways component.
    pub location: Option<String>,
    pub location_name: Option<String>,
    /// Its state: an in-progress maintenance's, else what the platform's
    /// data says, made worse by any open incident that affects it.
    pub state: ComponentState,
    /// What the platform's own data says, before notices; `None` for a
    /// component the backend keeps no signal for, shown because a notice
    /// names it.
    pub automatic_state: Option<ComponentState>,
    /// For rentals, the hosts there that report, and for home gateways the
    /// shared gateways there that are healthy.
    pub healthy: Option<u32>,
    /// For rentals, the hosts listed there, and for home gateways the
    /// shared gateways that carry rentals there.
    pub total: Option<u32>,
    /// Why deposits or payouts are not operational.
    pub reason: Option<StatusReason>,
    /// The open notices that name it, scheduled maintenance included,
    /// newest first.
    pub notice_ids: Vec<Uuid>,
}

/// An incident or a planned maintenance the operator writes on the status
/// page, with its timed updates.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StatusNoticeView {
    pub notice_id: Uuid,
    pub kind: StatusNoticeKind,
    pub title: String,
    pub state: StatusNoticeState,
    /// What an open incident does to the components it names: degraded,
    /// partial or major outage. A maintenance's is under maintenance, from
    /// when it is in progress.
    pub impact: ComponentState,
    /// The keys of the components it affects.
    pub components: Vec<String>,
    /// When a planned maintenance is to begin and end.
    pub scheduled_start: Option<DateTime<Utc>>,
    pub scheduled_end: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// When it was resolved or completed.
    pub resolved_at: Option<DateTime<Utc>>,
    /// Newest first; the first one created it.
    pub updates: Vec<StatusNoticeUpdateView>,
}

/// One timed update of a status notice.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StatusNoticeUpdateView {
    pub update_id: Uuid,
    /// The notice's state from this update on.
    pub state: StatusNoticeState,
    pub message: String,
    pub created_at: DateTime<Utc>,
}

/// Where a pair of hosts meshes ([`HostMeshLinkCountView::kind`]).
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LanLinkKind {
    /// Two home hosts on one LAN.
    #[default]
    Lan,
    /// Two hosts across the internet that share running instances of one renter account, at least
    /// one of them a home host: only that account's instances reach each other over it.
    Internet,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// The state of a host mesh link ([`HostMeshLinkCountView::state`]).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LanLinkState {
    /// The link has not yet been proven available in both directions.
    Candidate,
    /// The link has been proven available in both directions.
    Proven,
    /// The link is no longer available.
    Lost,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// The state of a VPN connection ([`VpnConnectionView::state`]).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnConnectionState {
    /// Its gateway and address are being set up.
    Provisioning,
    /// Its gateway and address are set up.
    Ready,
    /// Stopped while the account's balance is out.
    Suspended,
    /// Deleted by the customer, or with the account.
    Deleted,
    /// It could not be set up; see [`VpnConnectionView::last_error`].
    Failed,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// The tracked connections a VPN connection's device may hold at once
/// ([`CreateVpnConnectionRequest::tracked_connections`]): 4,096 included,
/// the others for a monthly price.
pub const VPN_TRACKED_CONNECTION_TIERS: [u32; 3] = [4_096, 16_384, 65_536];

/// The tracked connections a VPN connection has when the request names
/// none.
pub const DEFAULT_VPN_TRACKED_CONNECTIONS: u32 = 4_096;

/// Create a VPN connection: one device, known by the `WireGuard` public key
/// its owner generated, on a gateway at `location` in `tier`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVpnConnectionRequest {
    /// Lowercase letters, digits and `-`, at most 63; `vpn-` and the
    /// end of its ID when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(deserialize_with = "known")]
    pub tier: GatewayTier,
    /// A location code, as [`VpnCatalogView::locations`] lists them.
    pub location: String,
    /// The device's `WireGuard` public key, standard base64 (44 characters).
    /// Never a private key.
    pub device_public_key: String,
    /// One of [`VPN_TRACKED_CONNECTION_TIERS`];
    /// [`DEFAULT_VPN_TRACKED_CONNECTIONS`] when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracked_connections: Option<u32>,
    /// Whether the device's new connections may leave through the
    /// gateway; allowed when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outgoing_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_option: Option<GatewayOfferSelection>,
}

/// Enable or disable a Shared IP instance's firewall
/// ([`InstanceView::firewall`]).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetInstanceFirewallRequest {
    pub enabled: bool,
}

/// Allow or block traffic from the internet to a VPN connection's device.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetVpnIncomingRequest {
    pub allowed: bool,
}

/// Allow or block the new connections a VPN connection's device opens
/// through its gateway. Replies to incoming connections pass either way.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetVpnOutgoingRequest {
    pub allowed: bool,
}

/// Replace a ready VPN connection's device key with another the customer
/// generated: its gateway takes the new key at its next poll, and the old
/// key stops working then. One rotation at a time.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateVpnKeyRequest {
    /// The device's new `WireGuard` public key, standard base64 (44
    /// characters). Never a private key.
    pub public_key: String,
}

/// Change a VPN connection's tracked connections to another of
/// [`VPN_TRACKED_CONNECTION_TIERS`]: up while its gateway has room, down
/// always.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetVpnTrackedConnectionsRequest {
    pub tracked_connections: u32,
}

/// Change where ports of a Shared IP VPN connection's slice are forwarded
/// to: each named public port to the machine's port given; the others stay.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetVpnPortForwardsRequest {
    /// At least one, each public port once, every one of the connection's
    /// slice ([`VpnConnectionView::port_forwards`]).
    pub forwards: Vec<VpnPortForwardChange>,
}

/// One change of a Shared IP VPN connection's ports, in a
/// [`SetVpnPortForwardsRequest`].
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VpnPortForwardChange {
    pub public_port: u16,
    /// 0 to 65535; 0 closes the public port.
    pub device_port: u16,
}

/// A price change of a VPN connection that takes effect later: a rise
/// after its 90-day notice.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VpnPriceChangeView {
    /// `gateway_base` (a month), `gateway_traffic` (a TB) or `tracked`
    /// (a month).
    pub component: String,
    pub microusd: u64,
    pub announced_at: DateTime<Utc>,
    pub effective_at: DateTime<Utc>,
}

/// A port of a Shared IP VPN connection's slice and the device's port it
/// reaches.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VpnPortForwardView {
    pub public_port: u16,
    /// 0: closed.
    pub device_port: u16,
}

const fn outgoing_allowed_default() -> bool {
    true
}

/// One of the account's VPN connections. It never carries a private key or
/// the device's own address.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VpnConnectionView {
    pub id: Uuid,
    pub name: String,
    pub tier: GatewayTier,
    pub location: String,
    pub location_name: String,
    /// The location's ISO 3166-1 alpha-2 code; empty from an older API.
    #[serde(default)]
    pub country_code: String,
    pub state: VpnConnectionState,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub ready_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub ended_at: Option<DateTime<Utc>>,
    /// The device's `WireGuard` public key, standard base64.
    pub device_public_key: String,
    pub tracked_connections: u32,
    /// Whether traffic from the internet reaches the device.
    pub incoming_allowed: bool,
    /// Whether the device's new connections leave through the gateway;
    /// allowed from an older API.
    #[serde(default = "outgoing_allowed_default")]
    pub outgoing_allowed: bool,
    /// The device's tunnel address, a /32 in its configuration.
    #[serde(default)]
    pub tunnel_address: Option<String>,
    /// The public address traffic leaves from: the connection's own, or
    /// its gateway's for a Shared IP slice.
    #[serde(default)]
    pub public_ipv4: Option<String>,
    /// The device's public IPv6 address with its assigned unit length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ipv6: Option<String>,
    /// A Shared IP connection's forwarded ports, changed with
    /// `SetVpnPortForwards`.
    #[serde(default)]
    pub port_forwards: Vec<VpnPortForwardView>,
    /// A Shared IP connection's source ports of `public_ipv4`.
    #[serde(default)]
    pub outgoing_ports: Option<PortRangeView>,
    /// `address:port` of the gateway's tunnel, once ready.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// The gateway's `WireGuard` public key, standard base64, once ready.
    #[serde(default)]
    pub gateway_public_key: Option<String>,
    #[serde(default)]
    pub base_microusd_per_month: Option<u64>,
    #[serde(default)]
    pub traffic_microusd_per_tib: Option<u64>,
    #[serde(default)]
    pub tracked_connections_microusd_per_month: Option<u64>,
    #[serde(default)]
    pub last_error: Option<String>,
    /// Its price changes to come; empty from a backend of before 161b.
    #[serde(default)]
    pub pending_price_changes: Vec<VpnPriceChangeView>,
    /// The revision of the device key, which a rotation raises; none from
    /// a backend of before 161c, and without a live lease.
    #[serde(default)]
    pub key_revision: Option<u64>,
    /// The revision the gateway applied: below `key_revision` while a key
    /// is pending.
    #[serde(default)]
    pub applied_key_revision: Option<u64>,
    /// Why the gateway refused the current key, while it does.
    #[serde(default)]
    pub refused_reason: Option<String>,
    /// The device's latest handshake with the gateway, since its current
    /// key was applied.
    #[serde(default)]
    pub last_handshake_at: Option<DateTime<Utc>>,
    /// This UTC month's traffic charge so far, of its settled intervals;
    /// none from a backend of before 275.
    #[serde(default)]
    pub traffic_month_microusd: Option<u64>,
    /// This UTC month's traffic so far, in and out, of the same settled
    /// intervals as [`Self::traffic_month_microusd`]; none from an older
    /// backend.
    #[serde(default)]
    pub traffic_month_bytes: Option<u64>,
    /// The tier's bandwidth limit, as the gateway applies it; none from
    /// a backend of before 282.
    #[serde(default)]
    pub bandwidth: Option<BandwidthView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_bandwidth: Option<GatewayBandwidthView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_move_job_id: Option<Uuid>,
    /// The VPN connection's current gateway is draining and its owner was
    /// asked to choose a replacement.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gateway_move_requested: bool,
}

/// What a VPN connection's gateway counted over the last hour and the last
/// day (`GetVpnConnectionTraffic`, item 278): its meter's counters paired
/// as billing pairs them, so a counter reset is no spike.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VpnTrafficView {
    /// The newest reading of the connection's counters; none before the
    /// first.
    #[serde(default)]
    pub observed_until: Option<DateTime<Utc>>,
    pub last_hour: VpnTrafficWindowView,
    pub last_day: VpnTrafficWindowView,
    /// The last 7 days, from the connection's 15-minute usage rows; none
    /// from an older backend.
    #[serde(default)]
    pub last_week: Option<VpnTrafficWindowView>,
    /// The last 30 days, as `last_week`.
    #[serde(default)]
    pub last_month: Option<VpnTrafficWindowView>,
}

/// The readings that ended within one window, summed.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VpnTrafficWindowView {
    pub window_started_at: DateTime<Utc>,
    pub window_ended_at: DateTime<Utc>,
    /// From the gateway to the device.
    pub in_bytes: u64,
    /// From the device to the gateway.
    pub out_bytes: u64,
}

/// The query of a series read (`GetVpnConnectionSeries`, and the
/// website's layer reads of an instance's, a host's and a machine's
/// series, which have no API route).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SeriesQuery {
    /// A range, `1h`, `24h` (the default), `7d`, `30d`, `90d` or `1y`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<String>,
    /// One graph (`cpu`, `memory`, `traffic` or `disk`); every graph the
    /// subject has by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<String>,
}

/// The series of one subject over a range, sized for a graph: one time per
/// step, whether or not anything was read then, and each series one value
/// per time.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct SeriesView {
    /// The range read, as its query names it.
    pub range: String,
    pub step_seconds: i64,
    /// Each point's start, oldest first.
    pub times: Vec<DateTime<Utc>>,
    /// The series that are reported; one that is not has no entry.
    pub series: Vec<SeriesValuesView>,
}

/// One series: `values[i]` is the point at `times[i]` of its
/// [`SeriesView`], null for time nothing covered.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct SeriesValuesView {
    /// `cpu_percent` (of the vCPUs), `memory_used_bytes`, or a rate:
    /// `network_ingress_bytes_per_second` and
    /// `network_egress_bytes_per_second` from the meter that bills the
    /// traffic, `disk_read_bytes_per_second` and
    /// `disk_written_bytes_per_second`.
    pub metric: String,
    pub values: Vec<Option<f64>>,
}

/// What a VPN connection of `tier` costs at a location, and whether one
/// can be created there now.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VpnTierOffer {
    pub tier: GatewayTier,
    pub room: bool,
    #[serde(default)]
    pub base_microusd_per_month: Option<u64>,
    #[serde(default)]
    pub traffic_microusd_per_tib: Option<u64>,
    /// A Shared IP slice's forwarded ports.
    #[serde(default)]
    pub incoming_ports: Option<u32>,
    /// The setup fee a connection of this tier is charged at creation;
    /// none from a backend of before 280 (and then not written, so the
    /// CLI's JSON is what that backend answered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_microusd: Option<u64>,
    /// The tier's bandwidth limit, as the gateway applies it; none from
    /// a backend of before 282 (and then not written, so the CLI's JSON is
    /// what that backend answered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<BandwidthView>,
}

/// A location where VPN connections are sold.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VpnLocationView {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateway_options: Vec<GatewayPriceOption>,
    pub location: String,
    pub display_name: String,
    pub country_code: String,
    #[serde(default)]
    pub tiers: Vec<VpnTierOffer>,
}

/// The monthly price of a tracked-connections tier.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VpnTrackedConnectionPrice {
    pub tracked_connections: u32,
    pub microusd_per_month: u64,
}

/// Gateway capacity for one supported VPN connection limit and outgoing mode.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VpnTrackedConnectionCapacity {
    pub tracked_connections: u32,
    pub outgoing_allowed: bool,
    pub locations: Vec<VpnLocationView>,
}

/// What VPN connections can be created: none while they are not offered.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VpnCatalogView {
    pub enabled: bool,
    #[serde(default)]
    pub locations: Vec<VpnLocationView>,
    #[serde(default)]
    pub tracked_connection_prices: Vec<VpnTrackedConnectionPrice>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tracked_connection_capacity: Vec<VpnTrackedConnectionCapacity>,
}

impl VpnCatalogView {
    /// Locations for the chosen cap and mode, falling back for older servers.
    pub fn locations_for(
        &self,
        tracked_connections: u32,
        outgoing_allowed: bool,
    ) -> &[VpnLocationView] {
        if self.tracked_connection_capacity.is_empty() {
            return &self.locations;
        }
        self.tracked_connection_capacity
            .iter()
            .find(|capacity| {
                capacity.tracked_connections == tracked_connections
                    && capacity.outgoing_allowed == outgoing_allowed
            })
            .map_or(&[], |capacity| capacity.locations.as_slice())
    }
}

/// A VM image build the refresh VM made, staged for its canary before the
/// operator publishes it (`StageImageBuildCandidate`, item 363): only the
/// platform's `image_refresh` account stages one. The fields are those the
/// operator's `image-builds set` publishes a build with; the build is
/// stored disabled, never chosen for anyone's instance, until the operator
/// enables it. The same request again answers the same build.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageImageBuildCandidateRequest {
    /// The refresh run that made the build.
    pub run_id: Uuid,
    /// The image's slug.
    pub image: String,
    /// The build's label, `YYYYMMDD-N`.
    pub label: String,
    /// The file on the images CDN.
    pub source_url: String,
    /// Hex-encoded SHA-256 of the file.
    pub sha256: String,
    /// The least root disk a size needs for the build.
    pub minimum_disk_bytes: u64,
    #[serde(deserialize_with = "known")]
    pub firmware: GuestFirmware,
    /// The build's x86-64 level, its base's.
    pub x86_64_level: u8,
    /// The label of the build of the same image it was made from; none for
    /// a build made from another file, of a level the image has, and for a
    /// builder image's build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_info_url: Option<String>,
    /// For a builder image's build only, and required for one: the label of
    /// the build of its base image (`debian-13`) it was baked on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_image_label: Option<String>,
    /// The file's size in bytes; required for a builder image's build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// The SSH key types its sshd takes beside [`SSH_PUBLIC_KEY_TYPES`], of
    /// [`IMAGE_SSH_PUBLIC_KEY_TYPES`]; as the build's test boot measured them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_ssh_key_types: Vec<String>,
}

/// A staged VM image build ([`StageImageBuildCandidateRequest`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ImageBuildCandidateView {
    /// What [`ReinstallInstanceRequest::build_id`] names.
    pub build_id: Uuid,
    pub image_id: Uuid,
    pub image: String,
    pub label: String,
    pub x86_64_level: u8,
    /// Whether the operator published it since.
    pub enabled: bool,
}

/// Stock container images of a release of the container images, staged for
/// the canary before the operator imports the release
/// (`StageContainerCandidates`, item 363): only the platform's
/// `image_refresh` account stages them, and only its redeploys with
/// [`RedeployInstanceRequest::candidate_run_id`] see them. The backend reads
/// the release's `images.json` as the import does (item 405a) and stages
/// the images that differ from the stock, each pinned by its digest, from
/// the registry namespace the stock images come from. Once a run staged
/// images, the same run again answers them again.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageContainerCandidatesRequest {
    /// The refresh run that tests them.
    pub run_id: Uuid,
    /// The release's `images.json`, as it was published.
    pub images_json: String,
    /// The prepared artifact and its expected stock generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<KeptImageRun>,
}

/// Identifies one managed kept-image promotion. These fields are fixed
/// before the registry uploader submits the proof.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeptImageRun {
    pub slug: String,
    pub generation: i64,
    pub previous_digest: Option<String>,
    pub digest: String,
    pub public_base: String,
    pub upstream_revision: String,
    pub lock_sha256: String,
}

/// Source enabled by the operator. The slug names the upstream branch.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ManagedKeptImage {
    pub slug: String,
    pub supported_through: chrono::NaiveDate,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeptImagePhase {
    Prepared,
    Pending,
    Published,
    Superseded,
    Recovered,
    Failed,
    #[serde(other)]
    Unknown,
}

/// The primary's current promotion for a kept slug.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeptImageReceipt {
    pub run_id: Uuid,
    pub source: KeptImageRun,
    pub entry: StockImage,
    pub phase: KeptImagePhase,
    pub stock_revision: Option<i64>,
    pub stock_committed_at: Option<DateTime<Utc>>,
    pub public_commit: Option<String>,
}

/// A primary read, including the switches and the actual current stock.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeptImageState {
    pub managed: Option<ManagedKeptImage>,
    pub auto_publish: bool,
    pub stock: Option<StockImage>,
    pub generation: i64,
    pub receipt: Option<KeptImageReceipt>,
    pub verified: Option<KeptImageVerifiedPair>,
}

/// The public tree and stock entry whose pairing the publisher confirmed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeptImageVerifiedPair {
    pub public_commit: String,
    pub lock_sha256: String,
    pub entry: StockImage,
}

/// The uploader attests that this exact image and lock passed the floor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareKeptImageRequest {
    pub run_id: Uuid,
    pub source: KeptImageRun,
    pub previous_entry: Option<StockImage>,
    pub entry: StockImage,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeptImageGitOutcome {
    Published,
    Superseded,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveKeptImageRequest {
    pub generation: i64,
    pub outcome: KeptImageGitOutcome,
    pub public_commit: String,
}

/// Staged stock container images ([`StageContainerCandidatesRequest`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ContainerCandidatesView {
    pub run_id: Uuid,
    /// The release, `images-YYYYMMDD-N`, as the images' tags name it.
    pub container_release: String,
    /// The staged images' slugs, sorted: those that differ from the stock,
    /// none when every image is in the stock already.
    pub images: Vec<String>,
}

/// The most results one [`RecordPlatformChecksRequest`] carries.
pub const MOST_PLATFORM_CHECK_RESULTS: usize = 32;

/// The longest [`PlatformCheckResult::message`], in characters.
pub const PLATFORM_CHECK_MESSAGE_CHARS: usize = 500;

/// The results of a refresh run's platform checks on its canaries
/// (`RecordPlatformChecks`, item 367): snapshots, backups, power, clones and
/// the console, tested each run apart from any image. Only the platform's
/// `image_refresh` account records them. A result sent again for the same
/// run, runtime and check replaces the one recorded.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordPlatformChecksRequest {
    /// The refresh run that ran the checks.
    pub run_id: Uuid,
    /// 1 to [`MOST_PLATFORM_CHECK_RESULTS`].
    pub results: Vec<PlatformCheckResult>,
}

/// One platform check's result ([`RecordPlatformChecksRequest`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformCheckResult {
    /// `vm` or `container`: the canary it ran on.
    pub runtime: String,
    /// The check's name, such as `snapshot` or `backup_hosted`.
    pub check: String,
    /// `passed`, `failed` or `skipped`.
    pub outcome: String,
    /// Why it failed or was skipped; at most
    /// [`PLATFORM_CHECK_MESSAGE_CHARS`] characters.
    #[serde(default)]
    pub message: String,
    pub duration_ms: u32,
    /// The canary it ran on, one of the account's instances.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<Uuid>,
    pub finished_at: DateTime<Utc>,
}

/// The recorded platform checks of a run ([`RecordPlatformChecksRequest`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PlatformChecksRecordedView {
    pub run_id: Uuid,
    /// How many results the request carried, each now recorded.
    pub recorded: u32,
}

/// What the refresh VM decides from (`GetImageRefreshCatalog`, item
/// 405d), read by the platform's `image_refresh` account alone: each image
/// as the operator reads it, with its enabled builds, each level's current
/// build and the account's staged builds no run was recorded for yet (under
/// 30 days old, at most 20 an image); the stock container images; the
/// releases' public key; and whether the backend publishes what passes.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ImageRefreshCatalogView {
    pub generated_at: DateTime<Utc>,
    /// Each image as `{resource, resource_key, revision, values}`, its
    /// `values.builds` bounded as above. A builder image names the image it
    /// is baked on in `values.refresh_base_image`.
    pub images: Vec<serde_json::Value>,
    pub container_default_images: Vec<StockImage>,
    pub release_public_key_pem: String,
    #[serde(default)]
    pub auto_publish: ImageRefreshAutoPublish,
}

/// Whether the backend publishes a refresh run that passed
/// ([`ImageRefreshCatalogView::auto_publish`]): the operator's two pause
/// settings, `image_refresh_auto_publish` and
/// `image_refresh_auto_publish_builders`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ImageRefreshAutoPublish {
    /// The stock VM images and the stock container images.
    pub images: bool,
    /// The two builder VM images.
    pub builder_images: bool,
}

impl Default for ImageRefreshAutoPublish {
    fn default() -> Self {
        Self {
            images: true,
            builder_images: true,
        }
    }
}

/// One refresh run as the refresh VM wrote it, for the backend to record
/// and publish (`RecordImageRefreshRun`, item 405d): only the platform's
/// `image_refresh` account records one. The backend publishes a VM build
/// the run staged whose canary passed, or imports a container release
/// with each image that did not pass its canary put back, unless the
/// operator paused publishing (409 `image_publishing_paused`, nothing
/// written). A run recorded once answers its recorded outcome again.
/// Fields the record holds beyond these are ignored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RecordImageRefreshRunRequest {
    pub run_id: Uuid,
    /// `vm`, `container` or `kept_container`.
    pub kind: String,
    /// What the VM found: for `vm` `passed`, `canary_failed`,
    /// `build_failed` or `superseded`; for `container` `tested` or
    /// `build_failed`.
    pub outcome: String,
    #[serde(default)]
    pub message: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// A `vm` run's image slug and x86-64 level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x86_64_level: Option<u8>,
    /// The build it was made from, and its new build's label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openssh: Option<String>,
    /// A `container` run's release, `images-YYYYMMDD-N`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_release: Option<String>,
    /// The images the backend staged for the run, which it tested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<Vec<String>>,
    /// The release's `images.json`, as it was published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images_json: Option<String>,
    /// The release's `builder-images.json`, as it was published, when it
    /// has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_images_json: Option<String>,
    /// The canary's verdicts; none for a run that never reached one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<ImageRefreshCanary>,
    /// The exact artifact prepared and staged for a managed kept image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<KeptImageRun>,
}

/// A refresh run's canary verdict ([`RecordImageRefreshRunRequest`]): a
/// VM build's whole, or a container release's per image.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ImageRefreshCanary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// A container release's verdicts, by image slug.
    #[serde(
        default,
        deserialize_with = "deserialize_image_refresh_verdicts",
        skip_serializing_if = "Option::is_none"
    )]
    pub images: Option<std::collections::BTreeMap<String, ImageRefreshVerdict>>,
}

fn deserialize_image_refresh_verdicts<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<std::collections::BTreeMap<String, ImageRefreshVerdict>>, D::Error> {
    use std::{
        collections::{BTreeMap, btree_map::Entry},
        fmt,
    };

    struct Verdicts(BTreeMap<String, ImageRefreshVerdict>);
    struct VerdictVisitor;

    impl<'de> serde::de::Visitor<'de> for VerdictVisitor {
        type Value = Verdicts;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("image refresh verdicts keyed by unique image slugs")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut entries: A,
        ) -> Result<Verdicts, A::Error> {
            let mut verdicts = BTreeMap::new();
            while let Some((slug, verdict)) = entries.next_entry::<String, ImageRefreshVerdict>()? {
                match verdicts.entry(slug) {
                    Entry::Vacant(entry) => {
                        entry.insert(verdict);
                    }
                    Entry::Occupied(entry) => {
                        return Err(serde::de::Error::custom(format_args!(
                            "duplicate image refresh verdict for {}",
                            entry.key()
                        )));
                    }
                }
            }
            Ok(Verdicts(verdicts))
        }
    }

    impl<'de> Deserialize<'de> for Verdicts {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_map(VerdictVisitor)
        }
    }

    Option::<Verdicts>::deserialize(deserializer).map(|verdicts| verdicts.map(|map| map.0))
}

/// One image's canary verdict ([`ImageRefreshCanary::images`]).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ImageRefreshVerdict {
    #[serde(default)]
    pub passed: bool,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freebsd: Option<FreeBsdImageRefreshEvidence>,
}

/// The runner's evidence from the standing FreeBSD container canary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FreeBsdImageRefreshEvidence {
    pub run_id: Uuid,
    pub release: String,
    pub slug: String,
    /// The full canonical OCI reference, pinned by digest.
    pub digest: String,
    pub instance_id: Uuid,
    pub redeploy_job_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_job_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_job_id: Option<Uuid>,
}

/// How a recorded refresh run ended ([`ImageRefreshRunRecordedView`]).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageRefreshRunOutcome {
    Published,
    Imported,
    /// The backend verified a private container canary and imported nothing.
    Verified,
    BuildFailed,
    PublishFailed,
    CanaryFailed,
    Superseded,
    /// An outcome of a newer backend, which this release does not know.
    #[serde(other)]
    Unknown,
}

/// What became of a container release's native builder images
/// ([`ImageRefreshRunRecordedView::builder_outcome`]).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BuilderImagesOutcome {
    /// The builders catalog holds the release's images.
    Published,
    /// A newer release's stock or builder images came first.
    Superseded,
    /// No builder images to import: the release has none, an image was
    /// put back, the run imported nothing or the builders app is off.
    Skipped,
    /// The release's builder images were refused for good.
    Refused,
    /// Not imported yet: the same record again tries again.
    Pending,
    /// An outcome of a newer backend, which this release does not know.
    #[serde(other)]
    Unknown,
}

/// A recorded refresh run ([`RecordImageRefreshRunRequest`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ImageRefreshRunRecordedView {
    pub run_id: Uuid,
    pub outcome: ImageRefreshRunOutcome,
    pub message: String,
    /// A container run's builder images; none for a VM run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_outcome: Option<BuilderImagesOutcome>,
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SSH_PUBLIC_KEY_BYTES, OfferingView, RecordImageRefreshRunRequest,
        TRAFFIC_PRICE_UNIT_BYTES, image_ssh_public_key_type, refused_ssh_public_key_type,
        ssh_key_sha256, ssh_public_key_fingerprint, traffic_bytes_parts, traffic_charge,
        valid_guest_ssh_public_key, valid_ssh_public_key,
    };

    /// A key line of type `algorithm` whose blob holds `strings` as SSH
    /// strings, then `tail`.
    fn key_line(algorithm: &str, strings: &[&[u8]], tail: &[u8]) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let mut blob = Vec::new();
        for string in strings {
            blob.extend_from_slice(&u32::try_from(string.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(string);
        }
        blob.extend_from_slice(tail);
        format!("{algorithm} {} renter@laptop", STANDARD.encode(blob))
    }

    /// An `ssh-mldsa44-ed25519` key (item 506) is one a guest may take, of
    /// its exact length, and none anywhere else.
    #[test]
    fn an_mldsa44_ed25519_key_is_a_guests_alone() {
        const TYPE: &str = "ssh-mldsa44-ed25519";
        let key = key_line(TYPE, &[TYPE.as_bytes(), &[7; 1344]], &[]);
        assert!(valid_guest_ssh_public_key(&key));
        assert!(!valid_ssh_public_key(&key));
        assert_eq!(image_ssh_public_key_type(&key), Some(TYPE));
        assert!(key.len() < MAX_SSH_PUBLIC_KEY_BYTES);
        let (kind, fingerprint) = ssh_public_key_fingerprint(&key).unwrap();
        assert_eq!(kind, TYPE);
        assert!(fingerprint.starts_with("SHA256:"));
        assert!(ssh_key_sha256(&format!(" {key}\n")).is_some());

        let old = "ssh-mldsa44-ed25519@openssh.com";
        for refused in [
            key_line(TYPE, &[TYPE.as_bytes(), &[7; 1343]], &[]),
            key_line(TYPE, &[TYPE.as_bytes(), &[7; 1345]], &[]),
            // The right length with a wrong inner one, and bytes after it.
            key_line(TYPE, &[TYPE.as_bytes(), &[7; 1340]], &[7; 4]),
            key_line(TYPE, &[TYPE.as_bytes(), &[7; 1344]], &[0]),
            key_line(TYPE, &[TYPE.as_bytes()], &[7; 1344]),
            key_line(TYPE, &[TYPE.as_bytes()], &[]),
            key_line(TYPE, &[b"ssh-ed25519", &[7; 1344]], &[]),
            key_line(old, &[old.as_bytes(), &[7; 1344]], &[]),
            format!("restrict {key}"),
            format!("{key}\n{key}"),
        ] {
            assert!(!valid_guest_ssh_public_key(&refused), "{refused}");
            assert_eq!(ssh_public_key_fingerprint(&refused), None);
            assert_eq!(ssh_key_sha256(&refused), None);
        }
        // The types every guest takes are read as before.
        let ed25519 = key_line("ssh-ed25519", &[b"ssh-ed25519", &[7; 32]], &[]);
        assert!(valid_ssh_public_key(&ed25519) && valid_guest_ssh_public_key(&ed25519));
        assert_eq!(image_ssh_public_key_type(&ed25519), None);
        // Refused by a guest whose list does not name its type.
        assert_eq!(refused_ssh_public_key_type(&[], &key), Some(TYPE));
        assert_eq!(refused_ssh_public_key_type(&[TYPE.to_owned()], &key), None);
        assert_eq!(refused_ssh_public_key_type(&[], &ed25519), None);
        assert!(!valid_guest_ssh_public_key(&key_line(
            "ssh-ed25519",
            &[b"ssh-ed25519"],
            &[]
        )));
    }

    /// A home offering whose shared IP costs `base` a month and `combined`
    /// per TB, at `locations`.
    fn home_offering(base: u64, combined: u64, locations: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "offering_id": "of2_home", "provider_id": "0193a000-0000-7000-8000-000000000001",
            "provider_name": "Example", "host_mode": "home_gateway",
            "location": "gb-london", "location_name": "London", "country_code": "GB",
            "continent_code": "EU", "measured_latency_ms": null,
            "cpu_model": "AMD Ryzen 9 7950X", "cpu_tier": "shared_1x", "vcpu_count": 8,
            "memory_bytes": 16_u64 << 30, "root_disk_bytes": 100_u64 << 30,
            "root_storage_backend": "lvm_thin", "software_raid_levels": [],
            "storage_devices": [], "kinds": ["vm"],
            "base_price_microusd_per_month": 5_000_000,
            "full_utilization_price_microusd_per_month": 10_000_000,
            "network_prices": [{
                "gateway_tier": "shared_ip", "gateway_base_charge_microusd_per_month": base,
                "combined_microusd_per_tib": combined,
            }],
            "gateway_locations": locations,
            "sla_target_basis_points": 9_900, "sla_credit_multiplier": 1,
            "available_hosts": 1, "available_instances": 1,
        })
    }

    fn gateway_option(tier: &str, base: u64, traffic: u64, room: bool) -> serde_json::Value {
        serde_json::json!({
            "tier": tier, "base_microusd_per_month": base,
            "traffic_microusd_per_tib": traffic, "room": room, "base_bandwidth_mbit": 1_000,
        })
    }

    /// A location whose default shared IP costs `base` and `traffic`.
    fn gateway_location(
        code: &str,
        base: u64,
        traffic: u64,
        options: &[serde_json::Value],
    ) -> serde_json::Value {
        serde_json::json!({
            "location": code, "location_name": code, "country_code": "GB", "distance_km": 0,
            "bottleneck": false, "preselected": true,
            "shared_ip_base_charge_microusd_per_month": base,
            "shared_ip_network_microusd_per_tib": traffic, "gateway_options": options,
        })
    }

    /// Each option's location, base, full monthly price and combined rate.
    fn shared_ip_options(offering: serde_json::Value) -> Vec<(String, u64, u64, u64)> {
        let offering: OfferingView = serde_json::from_value(offering).unwrap();
        offering
            .shared_ip_options()
            .map(|choice| {
                (
                    choice.location.to_owned(),
                    choice.option.base_microusd_per_month,
                    choice.full_price_microusd_per_month,
                    choice.combined_microusd_per_tib,
                )
            })
            .collect()
    }

    #[test]
    fn shared_ip_options_are_the_default_locations_other_prices() {
        let london = |room| {
            gateway_location(
                "gb-london",
                200_000,
                3_000_000,
                &[
                    gateway_option("shared_bandwidth", 800_000, 1_000_000, true),
                    gateway_option("shared_ip", 200_000, 3_000_000, true),
                    gateway_option("shared_ip", 500_000, 2_000_000, room),
                ],
            )
        };
        let paris = gateway_location(
            "fr-paris",
            200_000,
            1_000_000,
            &[gateway_option("shared_ip", 300_000, 500_000, true)],
        );
        let both = serde_json::json!([london(true), paris]);
        assert_eq!(
            shared_ip_options(home_offering(200_000, 3_000_000, &both)),
            [("gb-london".to_owned(), 500_000, 10_500_000, 2_000_000)]
        );
        // The host's own $0.50 per TB stays in the option's rate.
        assert_eq!(
            shared_ip_options(home_offering(200_000, 3_500_000, &both)),
            [("gb-london".to_owned(), 500_000, 10_500_000, 2_500_000)]
        );
        let bangkok = serde_json::json!([gateway_location(
            "sg-singapore",
            200_000,
            9_000_000,
            &[
                gateway_option("shared_ip", 200_000, 9_000_000, true),
                gateway_option("shared_ip", 500_000, 2_000_000, true),
            ],
        )]);
        assert_eq!(
            shared_ip_options(home_offering(200_000, 9_000_000, &bangkok)),
            [("sg-singapore".to_owned(), 500_000, 10_500_000, 2_000_000)]
        );

        // An option without room; an offering's price of another location,
        // by its base or with a rate below the gateway's own.
        let full = serde_json::json!([london(false)]);
        assert!(shared_ip_options(home_offering(200_000, 3_000_000, &full)).is_empty());
        assert!(shared_ip_options(home_offering(100_000, 3_000_000, &both)).is_empty());
        assert!(shared_ip_options(home_offering(200_000, 2_999_999, &both)).is_empty());
        // A location that is full or behind a bottleneck is not the default.
        for flag in ["shared_ip_full", "bottleneck"] {
            let mut place = london(true);
            place[flag] = true.into();
            let only = serde_json::json!([place]);
            assert!(shared_ip_options(home_offering(200_000, 3_000_000, &only)).is_empty());
        }
        // A cloud offering has no gateway location.
        let mut cloud = home_offering(0, 1_000_000, &serde_json::json!([]));
        cloud["host_mode"] = "cloud_routed".into();
        assert!(shared_ip_options(cloud).is_empty());
    }

    #[test]
    fn image_refresh_records_round_trip_freebsd_evidence() {
        use serde_json::json;

        let run_id = "0193a000-0000-7000-8000-000000000001";
        let release = "images-20261224-1";
        let slug = "freebsd-15.2";
        let old = json!({
            "run_id": run_id, "kind": "container", "outcome": "tested", "message": "",
            "container_release": release, "changed": [slug],
            "started_at": "2026-12-24T01:00:00Z", "finished_at": "2026-12-24T01:10:00Z",
            "canary": {"images": {(slug): {"passed": true, "message": "passed"}}},
        });
        let mut prior = old.clone();
        prior["canary"]["images"][slug]["freebsd"] = json!({
            "run_id": run_id, "release": release, "slug": slug,
            "digest": format!("ghcr.io/ghostrack-io/freebsd@sha256:{}", "b".repeat(64)),
            "instance_id": "0193a000-0000-7000-8000-000000000002",
            "redeploy_job_id": "0193a000-0000-7000-8000-000000000003",
        });
        let mut restarted = prior.clone();
        let evidence = &mut restarted["canary"]["images"][slug]["freebsd"];
        evidence["stop_job_id"] = json!("0193a000-0000-7000-8000-000000000004");
        evidence["start_job_id"] = json!("0193a000-0000-7000-8000-000000000005");
        for value in [old, prior, restarted] {
            let decoded: RecordImageRefreshRunRequest =
                serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(decoded).unwrap(), value);
        }
    }

    #[test]
    fn traffic_is_charged_per_tb_rounded_down() {
        assert_eq!(traffic_charge(TRAFFIC_PRICE_UNIT_BYTES, 500_000), 500_000);
        assert_eq!(traffic_charge(TRAFFIC_PRICE_UNIT_BYTES, 1), 1);
        assert_eq!(traffic_charge(TRAFFIC_PRICE_UNIT_BYTES - 1, 1), 0);
        assert_eq!(traffic_charge(1 << 40, 500_000), 549_755);
        assert_eq!(traffic_charge(0, u64::MAX), 0);
        assert_eq!(traffic_charge(u64::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn traffic_amounts_use_decimal_units() {
        for (bytes, number, unit) in [
            (0, "0", "B"),
            (999, "999", "B"),
            (1_000, "1", "KB"),
            (1_500, "1.5", "KB"),
            (999_949, "999.9", "KB"),
            (999_999, "1000", "KB"),
            (2_000_000, "2", "MB"),
            (5_550_000_000, "5.6", "GB"),
            (1 << 40, "1.1", "TB"),
            (3_000_000_000_000_000, "3", "PB"),
            (u64::MAX, "18446.7", "PB"),
        ] {
            let bytes: u64 = bytes;
            assert_eq!(
                traffic_bytes_parts(bytes),
                (number.to_owned(), unit),
                "{bytes}"
            );
            assert_eq!(
                traffic_bytes_parts(u128::from(bytes)),
                (number.to_owned(), unit)
            );
        }
    }

    #[test]
    fn provider_website_patch_can_keep_clear_or_set_the_url() {
        use serde_json::json;

        for (body, expected) in [
            (json!({"name": "Acme Cloud"}), None),
            (
                json!({"name": "Acme Cloud", "website_url": null}),
                Some(None),
            ),
            (
                json!({"name": "Acme Cloud", "website_url": "https://example.com/"}),
                Some(Some("https://example.com/".to_owned())),
            ),
        ] {
            let request: super::RequestProviderDisplayNameRequest =
                serde_json::from_value(body.clone()).unwrap();
            assert_eq!(request.website_url, expected);
            assert_eq!(serde_json::to_value(request).unwrap(), body);
        }
    }

    use super::*;

    #[test]
    fn mesh_views_default_wan_earned_microusd_when_omitted() {
        let day: HostMeshDayView = serde_json::from_str(
            r#"{
                "usage_date": "2026-12-09",
                "wan_sent_bytes": 100,
                "wan_received_bytes": 200,
                "lan_sent_bytes": 300,
                "lan_received_bytes": 400,
                "lan_earned_microusd": 500
            }"#,
        )
        .expect("old HostMeshDayView without wan_earned_microusd must deserialize");
        assert_eq!(day.wan_earned_microusd, 0);
        assert_eq!(day.lan_earned_microusd, 500);

        let host: ProviderHostMeshView = serde_json::from_str(
            r#"{
                "host_id": "01900000-0000-7000-8000-000000000001",
                "host_label": "cloud-a",
                "wan_sent_bytes": 100,
                "wan_received_bytes": 200,
                "lan_sent_bytes": 300,
                "lan_received_bytes": 400,
                "lan_earned_microusd": 500,
                "internet_links": 1,
                "lan_links": 0
            }"#,
        )
        .expect("old ProviderHostMeshView without wan_earned_microusd must deserialize");
        assert_eq!(host.wan_earned_microusd, 0);
        assert_eq!(host.lan_earned_microusd, 500);
    }

    #[test]
    fn a_builder_place_reads_names_countries_and_codes() {
        let read = |text: &str| text.parse::<BuilderPlace>();
        for continent in Continent::ALL {
            let place = BuilderPlace::Continent(continent);
            assert_eq!(read(continent.name()).unwrap(), place);
            assert_eq!(read(&continent.name().to_uppercase()).unwrap(), place);
        }
        for text in ["EU", "eu"] {
            assert_eq!(read(text).unwrap().to_string(), "europe");
        }
        // The other continents' codes are countries.
        for (text, canonical) in [("de", "DE"), ("DE", "DE"), ("na", "NA"), ("as", "AS")] {
            assert_eq!(
                read(text).unwrap(),
                BuilderPlace::Country(canonical.to_owned())
            );
        }
        for (text, canonical) in [("eu-fra", "eu-fra"), ("EU-Fra", "eu-fra"), ("a1", "a1")] {
            assert_eq!(
                read(text).unwrap(),
                BuilderPlace::Location(canonical.to_owned())
            );
        }
        for text in ["", "a", "eu fra", " de", "eu_fra", "köln", &"a".repeat(65)] {
            assert_eq!(read(text), Err(InvalidBuilderPlace), "{text}");
        }
    }

    #[test]
    fn a_builder_place_round_trips_in_its_canonical_form() {
        for (text, canonical) in [
            ("EU", "europe"),
            ("North-America", "north-america"),
            ("de", "DE"),
            ("EU-FRA", "eu-fra"),
        ] {
            let place: BuilderPlace = text.parse().unwrap();
            assert_eq!(place.to_string(), canonical);
            assert_eq!(canonical.parse::<BuilderPlace>().unwrap(), place);
            let json = serde_json::to_value(&place).unwrap();
            assert_eq!(json, serde_json::json!(canonical));
            assert_eq!(serde_json::from_value::<BuilderPlace>(json).unwrap(), place);
        }
        assert!(serde_json::from_str::<BuilderPlace>("\"eu fra\"").is_err());
    }
}
