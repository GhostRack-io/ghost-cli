use serde::{Deserialize, Serialize};

/// The part of a VM's memory, the amount its size names (its nominal
/// RAM), that is the VM's own fixed overhead (QEMU, its devices): QEMU
/// gives the guest the rest ([`guest_memory_bytes`]). No more is reserved
/// for it, as it is inside the size's amount.
pub const GUEST_MEMORY_ALLOWANCE_BYTES: u64 = 64 * 1024 * 1024;

/// The RAM QEMU gives a guest whose size has `nominal_bytes`:
/// [`GUEST_MEMORY_ALLOWANCE_BYTES`] less. `None` for a size of no more than
/// the allowance, which leaves the guest nothing and is never offered.
#[must_use]
pub const fn guest_memory_bytes(nominal_bytes: u64) -> Option<u64> {
    match nominal_bytes.checked_sub(GUEST_MEMORY_ALLOWANCE_BYTES) {
        Some(guest) if guest > 0 => Some(guest),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
pub enum HostMode {
    #[cfg_attr(feature = "clap", value(alias = "home-gateway"))]
    HomeGateway,
    #[cfg_attr(feature = "clap", value(alias = "cloud-routed"))]
    CloudRouted,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum CpuTier {
    #[serde(rename = "shared_1x")]
    #[cfg_attr(feature = "clap", value(name = "shared_1x"))]
    Shared1x,
    #[serde(rename = "shared_2x")]
    #[cfg_attr(feature = "clap", value(name = "shared_2x"))]
    Shared2x,
    #[serde(rename = "shared_4x")]
    #[cfg_attr(feature = "clap", value(name = "shared_4x"))]
    Shared4x,
    /// Eight vCPUs to a logical CPU, for container instances only.
    #[serde(rename = "shared_8x")]
    #[cfg_attr(feature = "clap", value(name = "shared_8x"))]
    Shared8x,
    /// Sixteen vCPUs to a logical CPU, for container instances only.
    #[serde(rename = "shared_16x")]
    #[cfg_attr(feature = "clap", value(name = "shared_16x"))]
    Shared16x,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

impl CpuTier {
    /// Whether a VM may have this tier.
    #[must_use]
    pub const fn takes_vms(self) -> bool {
        matches!(self, Self::Shared1x | Self::Shared2x | Self::Shared4x)
    }

    /// How many vCPUs of the tier share a logical CPU; none for a tier of a
    /// newer release.
    pub const fn share_ratio(self) -> Option<u8> {
        match self {
            Self::Shared1x => Some(1),
            Self::Shared2x => Some(2),
            Self::Shared4x => Some(4),
            Self::Shared8x => Some(8),
            Self::Shared16x => Some(16),
            Self::Unknown => None,
        }
    }
    /// The thousandths of a logical CPU to reserve, rounded up so fractional
    /// shares cannot overfill a CPU cap. Unknown tiers have no share ratio.
    #[must_use]
    pub fn reserved_cpu_millis(self, vcpu_count: u32) -> Option<u64> {
        Some((u64::from(vcpu_count) * 1000).div_ceil(u64::from(self.share_ratio()?)))
    }
}

#[cfg(test)]
#[test]
fn shared_16x_reserves_rounded_cpu_and_takes_only_containers() {
    let tier = CpuTier::Shared16x;
    assert_eq!(tier.share_ratio(), Some(16));
    assert_eq!(tier.reserved_cpu_millis(1), Some(63));
    assert_eq!(tier.reserved_cpu_millis(2), Some(125));
    assert!(!tier.takes_vms());
    assert_eq!(serde_json::to_string(&tier).unwrap(), "\"shared_16x\"");
    assert_eq!(
        serde_json::from_str::<CpuTier>("\"shared_16x\"").unwrap(),
        tier
    );
    assert_eq!(
        serde_json::from_str::<CpuTier>("\"shared_future\"").unwrap(),
        CpuTier::Unknown
    );
    #[cfg(feature = "clap")]
    assert_eq!(
        <CpuTier as clap::ValueEnum>::from_str("shared_16x", false),
        Ok(tier)
    );
}

/// A size's CPU label: its vCPU count, such as "1 vCPU" or "4 vCPU".
/// Sharing tiers and reserved cores are left out; sizes with the same vCPU
/// count differ in RAM, disk and price. Uses plain spaces.
#[must_use]
pub fn size_cpu_text(vcpu_count: u32) -> String {
    format!("{vcpu_count} vCPU")
}

/// The firmware a guest boots with, part of its image artifact: most catalog
/// images boot with `SeaBIOS`, Debian 13 with UEFI.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum GuestFirmware {
    /// `SeaBIOS`.
    #[default]
    Bios,
    /// OVMF with secure boot off and a per-domain NVRAM from the OVMF
    /// template.
    Uefi,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageBackend {
    LvmThin,
    PreallocatedFile,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct HardwareDetails {
    pub memory_devices: Vec<MemoryDevice>,
    pub pcie_devices: Vec<PcieDevice>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct MemoryDevice {
    pub technology: String,
    pub size_bytes: u64,
    pub configured_speed_mts: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PcieDevice {
    pub device_class: String,
    pub vendor_id: String,
    pub device_id: String,
    pub current_link_speed: String,
    pub current_link_width: u32,
    pub maximum_link_speed: String,
    pub maximum_link_width: u32,
}

/// The transport of a hardware RAID controller's logical disk.
pub const HARDWARE_RAID_TRANSPORT: &str = "raid";

/// A drive's capacity in decimal units, as manufacturers specify it.
#[must_use]
pub fn drive_capacity_parts(bytes: u64) -> (String, &'static str) {
    const GB: u64 = 1_000_000_000;
    const TB: u64 = 1_000 * GB;
    if (GB..TB).contains(&bytes) {
        return (((bytes + GB / 2) / GB).to_string(), "GB");
    }

    let (unit, label) = if bytes >= TB { (TB, "TB") } else { (GB, "GB") };
    let hundredth = unit / 100;
    let rounded = bytes / hundredth + u64::from(bytes % hundredth >= hundredth / 2);
    let whole = rounded / 100;
    let fraction = rounded % 100;
    let number = match fraction {
        0 => whole.to_string(),
        n if n % 10 == 0 => format!("{whole}.{}", n / 10),
        n => format!("{whole}.{n:02}"),
    };
    (number, label)
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub struct StorageDeviceInventory {
    /// Device model reported by Linux, or a conservative generic label.
    pub model: String,
    /// Normalized transport such as `nvme`, `sata`, `sas`, `virtio`, or `unknown`.
    pub transport: String,
    pub rotational: bool,
    pub capacity_bytes: u64,
    /// Whether the controller's verified physical members include a rotating drive.
    #[serde(default)]
    pub raid_rotational: Option<bool>,
    /// The common physical interface of the controller's verified members.
    #[serde(default)]
    pub raid_transport: Option<String>,
}

impl Serialize for StorageDeviceInventory {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;

        // The positional wire encodes the Option. The website only needs
        // the media field for hardware RAID whose drives were verified.
        let include_media = self.raid_rotational.is_some() || !serializer.is_human_readable();
        let include_interface = self.raid_transport.is_some() || !serializer.is_human_readable();
        let mut fields = serializer.serialize_struct(
            "StorageDeviceInventory",
            4 + usize::from(include_media) + usize::from(include_interface),
        )?;
        fields.serialize_field("model", &self.model)?;
        fields.serialize_field("transport", &self.transport)?;
        fields.serialize_field("rotational", &self.rotational)?;
        fields.serialize_field("capacity_bytes", &self.capacity_bytes)?;
        if include_media {
            fields.serialize_field("raid_rotational", &self.raid_rotational)?;
        }
        if include_interface {
            fields.serialize_field("raid_transport", &self.raid_transport)?;
        }
        fields.end()
    }
}

impl StorageDeviceInventory {
    /// What a VM on this drive gets from it, whatever its model or exact
    /// size: hosts whose drives are of the same classes share an offering.
    /// The rotational flag counts only on a transport that names the
    /// hardware: a `virtio` disk reports rotation on some kernels and not
    /// on others. Hardware RAID volumes use their verified member media
    /// instead of the kernel flag. Other transports are [`StorageClass::Other`].
    #[must_use]
    pub fn class(&self) -> StorageClass {
        match (self.transport.as_str(), self.rotational) {
            (HARDWARE_RAID_TRANSPORT, _) => match self.raid_rotational {
                Some(false) if self.raid_transport.as_deref() == Some("nvme") => StorageClass::Nvme,
                Some(false) => StorageClass::Ssd,
                Some(true) => StorageClass::Hdd,
                None => StorageClass::Raid,
            },
            ("nvme", false) => StorageClass::Nvme,
            ("sata" | "sas", false) => StorageClass::Ssd,
            ("nvme" | "sata" | "sas", true) => StorageClass::Hdd,
            _ => StorageClass::Other,
        }
    }

    /// Whether this device represents a hardware RAID controller's volume.
    #[must_use]
    pub fn is_hardware_raid(&self) -> bool {
        self.transport == HARDWARE_RAID_TRANSPORT
    }

    /// The verified physical interface, including behind hardware RAID.
    #[must_use]
    pub fn physical_interface(&self) -> Option<&str> {
        match self.class() {
            StorageClass::Other | StorageClass::Raid => None,
            _ if self.is_hardware_raid() => self
                .raid_transport
                .as_deref()
                .filter(|interface| is_physical_storage_interface(interface)),
            _ => Some(&self.transport),
        }
    }

    /// Whether the drive's heads seek: its rotational flag, on any
    /// transport but a virtual disk's, whose flag says nothing of the disk
    /// below. A `virtio` disk reports rotation on some kernels and not on
    /// others, and a disk Linux names no transport for (`unknown`, such as a
    /// virtio-scsi or Xen disk) rotates unless it says otherwise. A hard
    /// disk on USB, as a home host's backup disk can be, rotates although
    /// [`Self::class`] does not call it one.
    #[must_use]
    pub fn rotates(&self) -> bool {
        match (self.transport.as_str(), self.raid_rotational) {
            (HARDWARE_RAID_TRANSPORT, Some(rotational)) => rotational,
            ("virtio" | "unknown", _) => false,
            _ => self.rotational,
        }
    }
}

/// The class of a drive ([`StorageDeviceInventory::class`]), ordered as a
/// storage profile lists its drive classes.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageClass {
    /// A solid-state drive on `NVMe`, directly attached or verified behind RAID.
    Nvme,
    /// A solid-state drive on SATA or SAS, or verified flash behind RAID.
    Ssd,
    /// A rotational drive on `NVMe`, SATA or SAS, or verified behind RAID.
    Hdd,
    /// A hardware RAID controller's logical disk with unknown media.
    Raid,
    /// A drive whose transport says nothing of the hardware (`virtio`,
    /// `unknown`, any but `nvme`, `sata`, `sas` and `raid`), rotational or
    /// not: never grouped with a real drive.
    Other,
}

impl StorageClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nvme => "nvme",
            Self::Ssd => "ssd",
            Self::Hdd => "hdd",
            Self::Raid => "raid",
            Self::Other => "other",
        }
    }
}

impl std::fmt::Display for StorageClass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Platform-wide policy for each guest's root disk, in whole MiB/s, KiB/s, IOPS and seconds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RootDiskIoPolicy {
    pub disk_io_nvme_sustained_mib_per_second: u32,
    pub disk_io_nvme_sustained_ceiling_mib_per_second: u32,
    pub disk_io_nvme_peak_mib_per_second: u32,
    pub disk_io_nvme_iops: u32,
    pub disk_io_ssd_sustained_mib_per_second: u32,
    pub disk_io_ssd_sustained_ceiling_mib_per_second: u32,
    pub disk_io_ssd_peak_mib_per_second: u32,
    pub disk_io_ssd_iops: u32,
    pub disk_io_hdd_sustained_mib_per_second: u32,
    pub disk_io_hdd_sustained_ceiling_mib_per_second: u32,
    pub disk_io_hdd_peak_mib_per_second: u32,
    pub disk_io_hdd_iops: u32,
    pub disk_io_sustained_floor_kib_per_second: u32,
    pub disk_io_peak_floor_kib_per_second: u32,
    pub disk_io_sustained_iops_floor: u32,
    pub disk_io_peak_iops_floor: u32,
    pub disk_io_iops_burst_multiplier: u32,
    pub disk_io_iops_burst_seconds: u32,
    pub disk_io_write_burst_seconds: u32,
}

impl Default for RootDiskIoPolicy {
    fn default() -> Self {
        Self {
            disk_io_nvme_sustained_mib_per_second: 64,
            disk_io_nvme_sustained_ceiling_mib_per_second: 16,
            disk_io_nvme_peak_mib_per_second: 1024,
            disk_io_nvme_iops: 128_000,
            disk_io_ssd_sustained_mib_per_second: 64,
            disk_io_ssd_sustained_ceiling_mib_per_second: 16,
            disk_io_ssd_peak_mib_per_second: 512,
            disk_io_ssd_iops: 32_000,
            disk_io_hdd_sustained_mib_per_second: 64,
            disk_io_hdd_sustained_ceiling_mib_per_second: 16,
            disk_io_hdd_peak_mib_per_second: 128,
            disk_io_hdd_iops: 128,
            disk_io_sustained_floor_kib_per_second: 64,
            disk_io_peak_floor_kib_per_second: 4096,
            disk_io_sustained_iops_floor: 4,
            disk_io_peak_iops_floor: 20,
            disk_io_iops_burst_multiplier: 8,
            disk_io_iops_burst_seconds: 60,
            disk_io_write_burst_seconds: 600,
        }
    }
}

impl RootDiskIoPolicy {
    /// Fallback on hosts that have never received a platform policy.
    #[must_use]
    pub fn legacy() -> Self {
        Self {
            disk_io_nvme_sustained_mib_per_second: 8,
            disk_io_ssd_sustained_mib_per_second: 8,
            disk_io_hdd_sustained_mib_per_second: 16,
            ..Self::default()
        }
    }

    /// Check bounds and the ordering of sustained and peak rates.
    ///
    /// # Errors
    ///
    /// Returns the setting name and requirement when a value is invalid.
    pub fn validate(self) -> Result<(), String> {
        const MAXIMUM_MIB_PER_SECOND: u32 = 65_536;
        const MAXIMUM_KIB_PER_SECOND: u32 = MAXIMUM_MIB_PER_SECOND * 1024;
        const MAXIMUM_IOPS: u32 = 4_000_000;
        let check = |key: &str, value, lower, upper| {
            if (lower..=upper).contains(&value) {
                Ok(())
            } else {
                Err(format!("{key} must be between {lower} and {upper}"))
            }
        };
        for (key, value, lower, upper) in [
            (
                "disk_io_nvme_sustained_mib_per_second",
                self.disk_io_nvme_sustained_mib_per_second,
                1,
                self.disk_io_nvme_peak_mib_per_second,
            ),
            (
                "disk_io_nvme_sustained_ceiling_mib_per_second",
                self.disk_io_nvme_sustained_ceiling_mib_per_second,
                self.disk_io_sustained_floor_kib_per_second
                    .div_ceil(1024)
                    .max(1),
                MAXIMUM_MIB_PER_SECOND,
            ),
            (
                "disk_io_nvme_peak_mib_per_second",
                self.disk_io_nvme_peak_mib_per_second,
                1,
                MAXIMUM_MIB_PER_SECOND,
            ),
            ("disk_io_nvme_iops", self.disk_io_nvme_iops, 1, MAXIMUM_IOPS),
            (
                "disk_io_ssd_sustained_mib_per_second",
                self.disk_io_ssd_sustained_mib_per_second,
                1,
                self.disk_io_ssd_peak_mib_per_second,
            ),
            (
                "disk_io_ssd_sustained_ceiling_mib_per_second",
                self.disk_io_ssd_sustained_ceiling_mib_per_second,
                self.disk_io_sustained_floor_kib_per_second
                    .div_ceil(1024)
                    .max(1),
                MAXIMUM_MIB_PER_SECOND,
            ),
            (
                "disk_io_ssd_peak_mib_per_second",
                self.disk_io_ssd_peak_mib_per_second,
                1,
                MAXIMUM_MIB_PER_SECOND,
            ),
            ("disk_io_ssd_iops", self.disk_io_ssd_iops, 1, MAXIMUM_IOPS),
            (
                "disk_io_hdd_sustained_mib_per_second",
                self.disk_io_hdd_sustained_mib_per_second,
                1,
                self.disk_io_hdd_peak_mib_per_second,
            ),
            (
                "disk_io_hdd_sustained_ceiling_mib_per_second",
                self.disk_io_hdd_sustained_ceiling_mib_per_second,
                self.disk_io_sustained_floor_kib_per_second
                    .div_ceil(1024)
                    .max(1),
                MAXIMUM_MIB_PER_SECOND,
            ),
            (
                "disk_io_hdd_peak_mib_per_second",
                self.disk_io_hdd_peak_mib_per_second,
                1,
                MAXIMUM_MIB_PER_SECOND,
            ),
            ("disk_io_hdd_iops", self.disk_io_hdd_iops, 1, MAXIMUM_IOPS),
            (
                "disk_io_sustained_floor_kib_per_second",
                self.disk_io_sustained_floor_kib_per_second,
                0,
                self.disk_io_peak_floor_kib_per_second,
            ),
            (
                "disk_io_peak_floor_kib_per_second",
                self.disk_io_peak_floor_kib_per_second,
                0,
                MAXIMUM_KIB_PER_SECOND,
            ),
            (
                "disk_io_sustained_iops_floor",
                self.disk_io_sustained_iops_floor,
                0,
                self.disk_io_peak_iops_floor,
            ),
            (
                "disk_io_peak_iops_floor",
                self.disk_io_peak_iops_floor,
                0,
                MAXIMUM_IOPS,
            ),
            (
                "disk_io_iops_burst_multiplier",
                self.disk_io_iops_burst_multiplier,
                1,
                64,
            ),
            (
                "disk_io_iops_burst_seconds",
                self.disk_io_iops_burst_seconds,
                1,
                3600,
            ),
            (
                "disk_io_write_burst_seconds",
                self.disk_io_write_burst_seconds,
                1,
                3600,
            ),
        ] {
            check(key, value, lower, upper)?;
        }
        Ok(())
    }
}

/// Effective root-pool storage class used for I/O budgets, ordered from
/// slowest to fastest (`Hdd < Ssd < Nvme`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootIoStorageClass {
    Hdd,
    Ssd,
    Nvme,
}

impl RootIoStorageClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hdd => "hdd",
            Self::Ssd => "ssd",
            Self::Nvme => "nvme",
        }
    }
}

impl std::fmt::Display for RootIoStorageClass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Optional provider-configured storage class fallback or lowering for a root
/// pool. Opaque hardware RAID can declare HDD or SSD. Verified media sets
/// the ceiling, and `NVMe` is only detected.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageClassOverride {
    Hdd,
    Ssd,
}

impl StorageClassOverride {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hdd => "hdd",
            Self::Ssd => "ssd",
        }
    }

    #[must_use]
    pub const fn into_root_io_storage_class(self) -> RootIoStorageClass {
        match self {
            Self::Hdd => RootIoStorageClass::Hdd,
            Self::Ssd => RootIoStorageClass::Ssd,
        }
    }
}

impl std::fmt::Display for StorageClassOverride {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Rejected storage class override that would raise a pool above its detected
/// storage class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageClassOverrideError {
    pub detected: RootIoStorageClass,
    pub requested: StorageClassOverride,
}

impl std::fmt::Display for StorageClassOverrideError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "storage_class `{}` cannot raise a root pool above its detected class `{}`",
            self.requested, self.detected
        )
    }
}

impl std::error::Error for StorageClassOverrideError {}

/// Pool-wide anti-abuse I/O budget derived from a root pool's effective
/// storage class and RAID 0 / RAID 10 scaling.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct RootPoolIoBudget {
    pub storage_class: RootIoStorageClass,
    pub raid_multiplier: u32,
    pub total_iops: u64,
    pub write_bytes_per_sec: u64,
    pub burst_write_bytes_per_sec: u64,
    sustained_write_ceiling: u64,
    sustained_write_floor: u64,
    peak_write_floor: u64,
    sustained_iops_floor: u64,
    peak_iops_floor: u64,
    iops_burst_multiplier: u64,
    iops_burst_seconds: u32,
    write_burst_seconds: u32,
}

/// Per-instance root-disk (`vda`) I/O limits and burst parameters.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct InstanceIoLimits {
    pub total_iops: u64,
    pub burst_total_iops: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_write_bytes_per_sec: Option<u64>,
    /// Configured IOPS burst length in seconds.
    pub burst_seconds: u32,
    /// Target time at peak write rate in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_burst_seconds: Option<u32>,
}

impl InstanceIoLimits {
    /// The write rate at peak. When there is no separate burst, the
    /// sustained write rate is the limit at all times.
    #[must_use]
    pub fn peak_write_bytes_per_second(self) -> Option<u64> {
        self.burst_write_bytes_per_sec.or(self.write_bytes_per_sec)
    }
}

/// Detect the effective root-pool I/O storage class from its backing devices
/// and pool-level rotational flag. Mixed-class pools take the slowest detected
/// class; unclassified non-rotational devices (`Raid` / `Other`) fall back to
/// `Ssd`.
#[must_use]
pub fn detected_io_storage_class(
    devices: &[StorageDeviceInventory],
    rotational: Option<bool>,
) -> RootIoStorageClass {
    devices
        .iter()
        .map(device_io_storage_class)
        .min()
        .unwrap_or(if rotational == Some(true) {
            RootIoStorageClass::Hdd
        } else {
            RootIoStorageClass::Ssd
        })
}

fn device_io_storage_class(device: &StorageDeviceInventory) -> RootIoStorageClass {
    match device.class() {
        // The controller's NVMe members describe its media. Its logical
        // disk uses the established SSD I/O budget for controller flash.
        StorageClass::Nvme if device.is_hardware_raid() => RootIoStorageClass::Ssd,
        StorageClass::Nvme => RootIoStorageClass::Nvme,
        StorageClass::Hdd => RootIoStorageClass::Hdd,
        StorageClass::Raid | StorageClass::Other if device.rotates() => RootIoStorageClass::Hdd,
        StorageClass::Ssd | StorageClass::Raid | StorageClass::Other => RootIoStorageClass::Ssd,
    }
}

/// Resolve a root pool's effective I/O storage class, rejecting any provider
/// override faster than the slowest verified device. An opaque hardware
/// RAID volume accepts either configurable class regardless of its rotational flag.
///
/// # Errors
///
/// Returns [`StorageClassOverrideError`] if `configured` requests a faster
/// storage class than the backing devices support.
pub fn resolve_io_storage_class(
    devices: &[StorageDeviceInventory],
    rotational: Option<bool>,
    configured: Option<StorageClassOverride>,
) -> Result<RootIoStorageClass, StorageClassOverrideError> {
    let detected = detected_io_storage_class(devices, rotational);
    match configured {
        None => Ok(detected),
        Some(requested) => {
            let target = requested.into_root_io_storage_class();
            let ceiling = devices
                .iter()
                .map(|device| {
                    if device.transport == HARDWARE_RAID_TRANSPORT
                        && device.raid_rotational.is_none()
                    {
                        RootIoStorageClass::Ssd
                    } else {
                        device_io_storage_class(device)
                    }
                })
                .min()
                .unwrap_or(detected);
            if target > ceiling {
                Err(StorageClassOverrideError {
                    detected: ceiling,
                    requested,
                })
            } else {
                Ok(target)
            }
        }
    }
}

/// Reproduce legacy agents' RAID scaling when the inventory predates explicit
/// I/O multipliers.
#[must_use]
pub fn raid_io_multiplier(raid_levels: &[String], devices: &[StorageDeviceInventory]) -> u32 {
    let physical_drives = (!devices.is_empty()
        && devices.iter().all(|device| !device.is_hardware_raid()))
    .then(|| u32::try_from(devices.len()).unwrap_or(u32::MAX));

    let striped = raid_levels.iter().any(|level| level == "raid0");
    let mirrored = raid_levels.iter().any(|level| level == "raid1");
    let striped_mirror = raid_levels.iter().any(|level| level == "raid10");
    let hardware_striped = raid_levels
        .iter()
        .any(|level| level == "hardware-raid0" || level == "hardware-raid10");

    if striped_mirror || (striped && mirrored) {
        physical_drives.map_or(2, |count| (count / 2).max(1))
    } else if striped {
        physical_drives.map_or(2, |count| count.max(1))
    } else if hardware_striped {
        2
    } else {
        1
    }
}

impl RootPoolIoBudget {
    /// Calculate the pool's budget using its inspected stripe width or explicit fallback.
    #[must_use]
    pub fn with_multiplier(
        effective_class: RootIoStorageClass,
        raid_multiplier: u32,
        policy: RootDiskIoPolicy,
    ) -> Self {
        let (base_iops, sustained_write, peak_write, ceiling) = match effective_class {
            RootIoStorageClass::Nvme => (
                policy.disk_io_nvme_iops,
                policy.disk_io_nvme_sustained_mib_per_second,
                policy.disk_io_nvme_peak_mib_per_second,
                policy.disk_io_nvme_sustained_ceiling_mib_per_second,
            ),
            RootIoStorageClass::Ssd => (
                policy.disk_io_ssd_iops,
                policy.disk_io_ssd_sustained_mib_per_second,
                policy.disk_io_ssd_peak_mib_per_second,
                policy.disk_io_ssd_sustained_ceiling_mib_per_second,
            ),
            RootIoStorageClass::Hdd => (
                policy.disk_io_hdd_iops,
                policy.disk_io_hdd_sustained_mib_per_second,
                policy.disk_io_hdd_peak_mib_per_second,
                policy.disk_io_hdd_sustained_ceiling_mib_per_second,
            ),
        };
        let raid_multiplier = raid_multiplier.clamp(1, 64);
        Self {
            storage_class: effective_class,
            raid_multiplier,
            total_iops: u64::from(base_iops) * u64::from(raid_multiplier),
            write_bytes_per_sec: u64::from(sustained_write) << 20,
            burst_write_bytes_per_sec: u64::from(peak_write) << 20,
            sustained_write_ceiling: u64::from(ceiling) << 20,
            sustained_write_floor: u64::from(policy.disk_io_sustained_floor_kib_per_second) << 10,
            peak_write_floor: u64::from(policy.disk_io_peak_floor_kib_per_second) << 10,
            sustained_iops_floor: u64::from(policy.disk_io_sustained_iops_floor),
            peak_iops_floor: u64::from(policy.disk_io_peak_iops_floor),
            iops_burst_multiplier: u64::from(policy.disk_io_iops_burst_multiplier),
            iops_burst_seconds: policy.disk_io_iops_burst_seconds,
            write_burst_seconds: policy.disk_io_write_burst_seconds,
        }
    }
}

/// Derive an instance's sustained and peak root-disk I/O limits from its
/// root pool budget, CPU tier, vCPU count, and the host's sellable thread
/// count (`allowed_numa_node_count * cpu_core_limit_per_numa_node`).
#[must_use]
pub fn instance_io_limits(
    budget: RootPoolIoBudget,
    cpu_tier: CpuTier,
    vcpu_count: u32,
    host_sellable_threads: u32,
) -> Option<InstanceIoLimits> {
    if vcpu_count == 0 || host_sellable_threads == 0 {
        return None;
    }
    let share_ratio = u128::from(cpu_tier.share_ratio()?);
    let den = share_ratio * u128::from(host_sellable_threads);
    let num = u128::from(vcpu_count).min(den);
    let guest_share = |pool_rate: u64| {
        let rate = u128::from(pool_rate).saturating_mul(num).div_ceil(den);
        u64::try_from(rate).unwrap_or(u64::MAX)
    };

    let iops_share = guest_share(budget.total_iops);
    let total_iops = iops_share.max(budget.sustained_iops_floor);
    let burst_total_iops = iops_share
        .saturating_mul(budget.iops_burst_multiplier)
        .max(budget.peak_iops_floor);

    let write = guest_share(budget.write_bytes_per_sec)
        .max(budget.sustained_write_floor)
        .min(budget.sustained_write_ceiling);
    let peak = guest_share(budget.burst_write_bytes_per_sec).max(budget.peak_write_floor);
    let has_write_burst = peak > write;

    Some(InstanceIoLimits {
        total_iops,
        burst_total_iops,
        write_bytes_per_sec: Some(write),
        burst_write_bytes_per_sec: has_write_burst.then_some(peak),
        burst_seconds: budget.iops_burst_seconds,
        write_burst_seconds: has_write_burst.then_some(budget.write_burst_seconds),
    })
}

/// The maximum guest serial console log tail: its last 64 KiB.
pub const MAXIMUM_CONSOLE_TAIL_BYTES: usize = 64 * 1024;

/// How cloud-init in a guest ended a boot, in the words of its own
/// `cloud-init status`: done, done with recoverable errors (degraded), or
/// with errors.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestInitializationStatus {
    Done,
    Degraded,
    Error,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

/// What happens when a container instance's process exits by itself.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    /// Start it again, after a wait that grows after quick exits.
    #[default]
    Always,
    /// Start it again only when it failed.
    OnFailure,
    /// Leave it off.
    Never,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImageCacheState {
    /// In the cache.
    Cached,
    /// Being downloaded, or paused while the downlink carries a download a
    /// job needs now or a network test.
    Downloading,
    /// To be downloaded after the images before it.
    Pending,
    /// Does not fit: in the cache's limit beside the cached images, or on
    /// its filesystem beside the room pre-downloads leave free.
    LeftOut,
    /// Its last download failed; it is tried again after a pause.
    Failed,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum PowerState {
    /// Start the guest.
    Running,
    /// Shut the guest down, forcing it off when it has not powered off
    /// two minutes after an ACPI shutdown request.
    Stopped,
    /// Shut the guest down as a stop does and start it again.
    Reboot,
    /// Force the guest off without asking it and start it again at once,
    /// as a reset button does: for a guest that hangs.
    Reset,
    /// Halt the guest with its memory kept on its host, to resume it with
    /// `running`. Refused for an instance that cannot be paused.
    Paused,
    /// A variant of a newer release, which this one does not know.
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    Unknown,
}

/// Interfaces recognized as physical storage.
#[must_use]
pub fn is_physical_storage_interface(interface: &str) -> bool {
    matches!(interface, "sata" | "sas" | "nvme")
}

/// The physical interface shared by every device in the supplied pools.
#[must_use]
pub fn common_storage_interface<'a>(
    devices: impl IntoIterator<Item = &'a StorageDeviceInventory>,
) -> Option<&'a str> {
    let mut devices = devices.into_iter();
    let interface = devices.next()?.physical_interface()?;
    devices
        .all(|device| device.physical_interface() == Some(interface))
        .then_some(interface)
}

/// The media words for a verified disk, optionally qualified by its interface.
#[must_use]
pub fn storage_media_label(rotational: bool, interface: Option<&str>) -> &'static str {
    match (rotational, interface) {
        (false, Some("sata")) => "SATA SSD",
        (true, Some("sata")) => "SATA HDD",
        (false, Some("sas")) => "SAS SSD",
        (true, Some("sas")) => "SAS HDD",
        (false, Some("nvme")) => "NVMe SSD",
        (true, Some("nvme")) => "NVMe HDD",
        (false, _) => "SSD",
        (true, _) => "HDD",
    }
}

/// The known media classes of one pool, joined by `/` in display order.
#[must_use]
pub fn drive_kinds(devices: &[StorageDeviceInventory]) -> Option<String> {
    drive_kinds_with_interface(devices, common_storage_interface(devices), "/")
}

/// The known media classes of a pool or offering with an explicit common
/// interface. A grouped offering supplies the interface of all its pools.
#[must_use]
pub fn drive_kinds_with_interface(
    devices: &[StorageDeviceInventory],
    interface: Option<&str>,
    separator: &str,
) -> Option<String> {
    let kinds: Vec<&str> = [
        (StorageClass::Nvme, "NVMe"),
        (StorageClass::Ssd, storage_media_label(false, interface)),
        (StorageClass::Hdd, storage_media_label(true, interface)),
    ]
    .into_iter()
    .filter(|(class, _)| devices.iter().any(|device| device.class() == *class))
    .map(|(_, label)| label)
    .collect();
    (!kinds.is_empty()).then(|| kinds.join(separator))
}

/// The kind of drive a storage pool's devices draw as, for a size's picture:
/// the whole pool, whatever its layout. Unknown kinds a later backend adds
/// decode as [`DriveKind::Unknown`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveKind {
    /// Every device is a solid-state drive using the `NVMe` interface.
    Nvme,
    /// Solid state that is not all `NVMe`: SATA or SAS SSDs, a hardware
    /// RAID's logical disk that does not rotate, or a virtual disk.
    Ssd,
    /// A hard disk somewhere in the pool.
    Hdd,
    #[serde(other)]
    Unknown,
}

/// The [`DriveKind`] of a pool's devices: `Hdd` when any device is a hard
/// disk (of class [`StorageClass::Hdd`], or a RAID or other device that
/// [`StorageDeviceInventory::rotates`]), `Nvme` when every device is `NVMe`,
/// else `Ssd`; `None` for no devices. A cloud host's virtual disk counts as
/// flash.
#[must_use]
pub fn drive_kind(devices: &[StorageDeviceInventory]) -> Option<DriveKind> {
    if devices.is_empty() {
        return None;
    }
    let hard_disk = devices.iter().any(|device| match device.class() {
        StorageClass::Hdd => true,
        StorageClass::Raid | StorageClass::Other => device.rotates(),
        StorageClass::Nvme | StorageClass::Ssd => false,
    });
    Some(if hard_disk {
        DriveKind::Hdd
    } else if devices
        .iter()
        .all(|device| device.class() == StorageClass::Nvme)
    {
        DriveKind::Nvme
    } else {
        DriveKind::Ssd
    })
}

#[cfg(test)]
mod drive_kind_tests {
    use super::*;
    #[test]
    fn kinds_are_unique_and_sorted_with_unknown_devices_omitted() {
        let device = |transport: &str, rotational| StorageDeviceInventory {
            raid_rotational: None,
            raid_transport: None,
            model: "disk".to_owned(),
            capacity_bytes: 1,
            transport: transport.to_owned(),
            rotational,
        };
        assert_eq!(drive_kinds(&[]), None);
        assert_eq!(drive_kinds(&[device("virtio", false)]), None);
        assert_eq!(
            drive_kinds(&[
                device("sata", true),
                device("nvme", false),
                device("sas", false),
                device("nvme", false)
            ])
            .as_deref(),
            Some("NVMe/SSD/HDD")
        );
    }

    #[test]
    fn a_pool_draws_as_one_drive_kind() {
        let device = |transport: &str, rotational| StorageDeviceInventory {
            raid_rotational: None,
            raid_transport: None,
            model: "disk".to_owned(),
            capacity_bytes: 1,
            transport: transport.to_owned(),
            rotational,
        };
        assert_eq!(drive_kind(&[]), None);
        assert_eq!(
            drive_kind(&[device("nvme", false), device("nvme", false)]),
            Some(DriveKind::Nvme)
        );
        assert_eq!(drive_kind(&[device("sata", false)]), Some(DriveKind::Ssd));
        assert_eq!(drive_kind(&[device("sas", true)]), Some(DriveKind::Hdd));
        // mixed pools: any hard disk makes the pool a hard disk's, flash
        // that is not all NVMe is an SSD's
        assert_eq!(
            drive_kind(&[device("nvme", false), device("sata", true)]),
            Some(DriveKind::Hdd)
        );
        assert_eq!(
            drive_kind(&[device("nvme", false), device("sata", false)]),
            Some(DriveKind::Ssd)
        );
        // a hardware RAID's logical disk by its rotation
        assert_eq!(drive_kind(&[device("raid", false)]), Some(DriveKind::Ssd));
        assert_eq!(drive_kind(&[device("raid", true)]), Some(DriveKind::Hdd));
        // a virtual disk is flash whatever its flag says
        assert_eq!(drive_kind(&[device("virtio", false)]), Some(DriveKind::Ssd));
        assert_eq!(drive_kind(&[device("virtio", true)]), Some(DriveKind::Ssd));
        assert_eq!(drive_kind(&[device("unknown", true)]), Some(DriveKind::Ssd));
        // a USB hard disk rotates although its class is Other
        assert_eq!(drive_kind(&[device("usb", true)]), Some(DriveKind::Hdd));
    }

    #[test]
    fn a_later_drive_kind_decodes_as_unknown() {
        assert_eq!(
            serde_json::from_str::<DriveKind>("\"optane\"").unwrap(),
            DriveKind::Unknown
        );
        assert_eq!(serde_json::to_string(&DriveKind::Nvme).unwrap(), "\"nvme\"");
    }
}

#[cfg(test)]
mod io_limits_tests {
    use super::*;

    fn dev(transport: &str, rotational: bool) -> StorageDeviceInventory {
        StorageDeviceInventory {
            raid_rotational: None,
            raid_transport: None,
            model: "disk".to_owned(),
            capacity_bytes: 1_000_000_000,
            transport: transport.to_owned(),
            rotational,
        }
    }

    fn levels(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn storage_device_json_adds_media_only_when_verified() {
        let mut device = dev("raid", true);
        assert!(
            serde_json::to_value(&device)
                .unwrap()
                .get("raid_rotational")
                .is_none()
        );
        let old = serde_json::to_value(&device).unwrap();
        assert!(old.get("raid_transport").is_none());
        assert_eq!(
            serde_json::from_value::<StorageDeviceInventory>(old).unwrap(),
            device
        );
        device.raid_rotational = Some(true);
        device.raid_transport = Some("sas".to_owned());
        let encoded = serde_json::to_value(&device).unwrap();
        assert_eq!(encoded["raid_rotational"], true);
        assert_eq!(encoded["raid_transport"], "sas");
        assert_eq!(
            postcard::from_bytes::<StorageDeviceInventory>(&postcard::to_stdvec(&device).unwrap())
                .unwrap(),
            device
        );
    }

    #[test]
    fn class_detection_and_mixed_pools() {
        assert_eq!(
            detected_io_storage_class(&[dev("nvme", false)], Some(false)),
            RootIoStorageClass::Nvme
        );
        assert_eq!(
            detected_io_storage_class(&[dev("sata", false)], Some(false)),
            RootIoStorageClass::Ssd
        );
        assert_eq!(
            detected_io_storage_class(&[dev("sas", true)], Some(true)),
            RootIoStorageClass::Hdd
        );
        assert_eq!(
            detected_io_storage_class(&[dev("raid", true)], Some(true)),
            RootIoStorageClass::Hdd
        );
        assert_eq!(
            detected_io_storage_class(&[dev("raid", false)], Some(false)),
            RootIoStorageClass::Ssd
        );
        assert_eq!(
            detected_io_storage_class(&[dev("virtio", false)], None),
            RootIoStorageClass::Ssd
        );
        assert_eq!(
            detected_io_storage_class(&[dev("virtio", true)], Some(true)),
            RootIoStorageClass::Ssd
        );
        assert_eq!(
            detected_io_storage_class(&[dev("usb", true)], Some(true)),
            RootIoStorageClass::Hdd
        );
        assert_eq!(
            detected_io_storage_class(&[], Some(true)),
            RootIoStorageClass::Hdd
        );
        assert_eq!(
            detected_io_storage_class(&[], Some(false)),
            RootIoStorageClass::Ssd
        );
        assert_eq!(
            detected_io_storage_class(&[], None),
            RootIoStorageClass::Ssd
        );
        // Mixed pools take slowest class
        assert_eq!(
            detected_io_storage_class(&[dev("nvme", false), dev("sata", false)], None),
            RootIoStorageClass::Ssd
        );
        assert_eq!(
            detected_io_storage_class(&[dev("sata", false), dev("sata", true)], None),
            RootIoStorageClass::Hdd
        );
        assert_eq!(
            detected_io_storage_class(&[dev("nvme", false), dev("virtio", false)], None),
            RootIoStorageClass::Ssd
        );
    }

    #[test]
    fn override_validation_allows_lowering_and_refuses_raising() {
        let nvme = [dev("nvme", false)];
        let ssd = [dev("sata", false)];
        let hdd = [dev("sata", true)];
        let raid_hdd = [dev("raid", true)];
        let raid_ssd = [dev("raid", false)];
        let other = [dev("virtio", false)];

        assert_eq!(
            resolve_io_storage_class(&nvme, None, Some(StorageClassOverride::Ssd)),
            Ok(RootIoStorageClass::Ssd)
        );
        assert_eq!(
            resolve_io_storage_class(&nvme, None, Some(StorageClassOverride::Hdd)),
            Ok(RootIoStorageClass::Hdd)
        );
        assert_eq!(
            resolve_io_storage_class(&ssd, None, Some(StorageClassOverride::Ssd)),
            Ok(RootIoStorageClass::Ssd)
        );
        assert_eq!(
            resolve_io_storage_class(&ssd, None, Some(StorageClassOverride::Hdd)),
            Ok(RootIoStorageClass::Hdd)
        );
        assert_eq!(
            resolve_io_storage_class(&hdd, Some(true), Some(StorageClassOverride::Hdd)),
            Ok(RootIoStorageClass::Hdd)
        );
        assert_eq!(
            resolve_io_storage_class(&hdd, Some(true), Some(StorageClassOverride::Ssd)),
            Err(StorageClassOverrideError {
                detected: RootIoStorageClass::Hdd,
                requested: StorageClassOverride::Ssd,
            })
        );
        assert_eq!(
            resolve_io_storage_class(&raid_hdd, Some(true), Some(StorageClassOverride::Ssd)),
            Ok(RootIoStorageClass::Ssd)
        );
        let verified_hdd = StorageDeviceInventory {
            raid_rotational: Some(true),
            raid_transport: None,
            ..dev("raid", false)
        };
        assert_eq!(verified_hdd.class(), StorageClass::Hdd);
        assert_eq!(
            resolve_io_storage_class(&[verified_hdd], None, Some(StorageClassOverride::Ssd)),
            Err(StorageClassOverrideError {
                detected: RootIoStorageClass::Hdd,
                requested: StorageClassOverride::Ssd,
            })
        );
        assert_eq!(
            resolve_io_storage_class(
                &[dev("raid", true), dev("sas", true)],
                None,
                Some(StorageClassOverride::Ssd),
            ),
            Err(StorageClassOverrideError {
                detected: RootIoStorageClass::Hdd,
                requested: StorageClassOverride::Ssd,
            })
        );
        assert_eq!(
            resolve_io_storage_class(&raid_ssd, Some(false), Some(StorageClassOverride::Ssd)),
            Ok(RootIoStorageClass::Ssd)
        );
        assert_eq!(
            resolve_io_storage_class(&raid_ssd, Some(false), Some(StorageClassOverride::Hdd)),
            Ok(RootIoStorageClass::Hdd)
        );
        assert_eq!(
            resolve_io_storage_class(&other, None, Some(StorageClassOverride::Hdd)),
            Ok(RootIoStorageClass::Hdd)
        );
    }

    #[test]
    fn raid_multiplier_rules() {
        let n1 = [dev("nvme", false)];
        let n2 = [dev("nvme", false), dev("nvme", false)];
        let n4 = [
            dev("nvme", false),
            dev("nvme", false),
            dev("nvme", false),
            dev("nvme", false),
        ];
        let n6 = vec![dev("nvme", false); 6];
        let n8 = vec![dev("nvme", false); 8];
        let hw = [dev("raid", false)];

        assert_eq!(raid_io_multiplier(&levels(&[]), &n1), 1);
        assert_eq!(raid_io_multiplier(&levels(&["raid1"]), &n2), 1);
        assert_eq!(raid_io_multiplier(&levels(&["raid5"]), &n4), 1);
        assert_eq!(raid_io_multiplier(&levels(&["raid6"]), &n4), 1);
        assert_eq!(raid_io_multiplier(&levels(&["raid0"]), &n2), 2);
        assert_eq!(raid_io_multiplier(&levels(&["raid0"]), &n4), 4);
        assert_eq!(raid_io_multiplier(&levels(&["raid0"]), &[]), 2);
        assert_eq!(raid_io_multiplier(&levels(&["raid10"]), &n2), 1);
        assert_eq!(raid_io_multiplier(&levels(&["raid10"]), &n4), 2);
        assert_eq!(raid_io_multiplier(&levels(&["raid10"]), &n6), 3);
        assert_eq!(raid_io_multiplier(&levels(&["raid10"]), &n8), 4);
        assert_eq!(raid_io_multiplier(&levels(&["raid0", "raid1"]), &n4), 2);
        assert_eq!(raid_io_multiplier(&levels(&["raid0", "raid1"]), &n6), 3);
        assert_eq!(raid_io_multiplier(&levels(&["raid10"]), &[]), 2);
        assert_eq!(raid_io_multiplier(&levels(&["hardware-raid0"]), &hw), 2);
        assert_eq!(raid_io_multiplier(&levels(&["hardware-raid10"]), &hw), 2);
        assert_eq!(raid_io_multiplier(&levels(&["hardware-raid1"]), &hw), 1);
        assert_eq!(raid_io_multiplier(&levels(&["hardware-raid"]), &hw), 1);
        // Hardware RAID device hides drive count even if paired with software raid0
        assert_eq!(raid_io_multiplier(&levels(&["raid0"]), &hw), 2);
    }

    #[test]
    fn verified_raid_media_changes_display_and_preserves_io_budgets() {
        for (rotational, class, label) in [
            (false, StorageClass::Ssd, "SATA SSD"),
            (true, StorageClass::Hdd, "SATA HDD"),
        ] {
            let opaque = dev("raid", rotational);
            let verified = StorageDeviceInventory {
                raid_rotational: Some(rotational),
                raid_transport: Some("sata".to_owned()),
                ..opaque.clone()
            };
            assert_eq!(opaque.class(), StorageClass::Raid);
            assert_eq!(verified.class(), class);
            assert_eq!(
                drive_kinds(std::slice::from_ref(&verified)).as_deref(),
                Some(label)
            );
            for topology in [
                levels(&["raid0", "hardware-raid10"]),
                levels(&["hardware-raid10"]),
            ] {
                let budget = |device| {
                    let devices = [device];
                    RootPoolIoBudget::with_multiplier(
                        resolve_io_storage_class(&devices, None, None).unwrap(),
                        raid_io_multiplier(&topology, &devices),
                        RootDiskIoPolicy::default(),
                    )
                };
                assert_eq!(budget(opaque.clone()), budget(verified.clone()));
            }
            for interface in [None, Some("sas")] {
                let mut other = verified.clone();
                other.raid_transport = interface.map(str::to_owned);
                assert_eq!(common_storage_interface([&verified, &other]), None);
                assert_eq!(
                    drive_kinds(&[verified.clone(), other]).as_deref(),
                    Some(storage_media_label(rotational, None))
                );
            }
        }
    }

    #[test]
    fn verified_nvme_arrays_keep_controller_flash_io_limits() {
        let opaque = dev("raid", false);
        let nvme = StorageDeviceInventory {
            raid_rotational: Some(false),
            raid_transport: Some("nvme".to_owned()),
            ..opaque.clone()
        };
        let devices = [nvme];
        assert_eq!(devices[0].class(), StorageClass::Nvme);
        assert_eq!(drive_kinds(&devices).as_deref(), Some("NVMe"));
        assert_eq!(drive_kind(&devices), Some(DriveKind::Nvme));
        assert_eq!(
            resolve_io_storage_class(&devices, None, None),
            resolve_io_storage_class(&[opaque], None, None)
        );
        assert_eq!(
            resolve_io_storage_class(&devices, None, None),
            Ok(RootIoStorageClass::Ssd)
        );

        let sas = [StorageDeviceInventory {
            raid_transport: Some("sas".to_owned()),
            ..devices[0].clone()
        }];
        assert_eq!(sas[0].class(), StorageClass::Ssd);
        assert_eq!(drive_kinds(&sas).as_deref(), Some("SAS SSD"));
    }

    #[test]
    fn raid_multiplier_scales_only_iops_for_each_pool_class() {
        for (class, base_iops, sustained_mib, peak_mib) in [
            (RootIoStorageClass::Nvme, 128_000, 8, 1024),
            (RootIoStorageClass::Ssd, 32_000, 8, 512),
            (RootIoStorageClass::Hdd, 128, 16, 128),
        ] {
            for multiplier in [1, 2, 4] {
                let budget = RootPoolIoBudget::with_multiplier(
                    class,
                    multiplier,
                    RootDiskIoPolicy::legacy(),
                );
                assert_eq!(budget.total_iops, base_iops * u64::from(multiplier));
                assert_eq!(budget.write_bytes_per_sec, sustained_mib << 20);
                assert_eq!(budget.burst_write_bytes_per_sec, peak_mib << 20);
            }
        }
    }

    #[test]
    fn instance_limits_examples_floors_burst_and_overflow() {
        let nvme = RootPoolIoBudget::with_multiplier(
            RootIoStorageClass::Nvme,
            1,
            RootDiskIoPolicy::legacy(),
        );
        let ssd = RootPoolIoBudget::with_multiplier(
            RootIoStorageClass::Ssd,
            1,
            RootDiskIoPolicy::legacy(),
        );
        let hdd = RootPoolIoBudget::with_multiplier(
            RootIoStorageClass::Hdd,
            1,
            RootDiskIoPolicy::legacy(),
        );

        // Shared 8x on 32 threads: 1/256 of the pool, with the guest floors.
        for (budget, iops, peak_iops, write, peak_write) in [
            (nvme, 500, 4_000, 64 << 10, 4 << 20),
            (ssd, 125, 1_000, 64 << 10, 4 << 20),
            (hdd, 4, 20, 64 << 10, 4 << 20),
        ] {
            assert_eq!(
                instance_io_limits(budget, CpuTier::Shared8x, 1, 32),
                Some(InstanceIoLimits {
                    total_iops: iops,
                    burst_total_iops: peak_iops,
                    write_bytes_per_sec: Some(write),
                    burst_write_bytes_per_sec: Some(peak_write),
                    burst_seconds: 60,
                    write_burst_seconds: Some(600),
                })
            );
        }

        // A rounded share of 3 keeps the sustained IOPS floor and peaks at 24.
        let limits = instance_io_limits(hdd, CpuTier::Shared2x, 1, 24).unwrap();
        assert_eq!(limits.total_iops, 4);
        assert_eq!(limits.burst_total_iops, 24);
        assert_eq!(limits.write_bytes_per_sec, Some(349_526));
        assert_eq!(limits.burst_write_bytes_per_sec, Some(4 << 20));

        // Both fractional write rates round up. IOPS multiply after rounding.
        let frac = instance_io_limits(ssd, CpuTier::Shared2x, 1, 24).unwrap();
        assert_eq!(frac.total_iops, 667);
        assert_eq!(frac.burst_total_iops, 5_336);
        assert_eq!(frac.write_bytes_per_sec, Some(174_763));
        assert_eq!(frac.burst_write_bytes_per_sec, Some(11_184_811));

        let full = instance_io_limits(nvme, CpuTier::Shared1x, 32, 32).unwrap();
        assert_eq!(full.total_iops, 128_000);
        assert_eq!(full.burst_total_iops, 1_024_000);
        assert_eq!(full.write_bytes_per_sec, Some(8 << 20));
        assert_eq!(full.burst_write_bytes_per_sec, Some(1024 << 20));

        assert_eq!(instance_io_limits(nvme, CpuTier::Shared1x, 0, 32), None);
        assert_eq!(instance_io_limits(nvme, CpuTier::Shared1x, 1, 0), None);
        assert_eq!(instance_io_limits(nvme, CpuTier::Unknown, 1, 32), None);

        for budget in [nvme, ssd, hdd] {
            let tiny = instance_io_limits(budget, CpuTier::Shared8x, 1, u32::MAX).unwrap();
            assert_eq!(tiny.write_bytes_per_sec, Some(64 << 10));
            assert_eq!(tiny.burst_write_bytes_per_sec, Some(4 << 20));
        }
    }

    #[test]
    fn platform_defaults_apply_budgets_and_ceilings_for_each_pool_class() {
        let policy = RootDiskIoPolicy::default();
        assert_eq!(policy.validate(), Ok(()));
        for (class, pool, ceiling) in [
            (RootIoStorageClass::Nvme, 64, 16),
            (RootIoStorageClass::Ssd, 64, 16),
            (RootIoStorageClass::Hdd, 64, 16),
        ] {
            let budget = RootPoolIoBudget::with_multiplier(class, 1, policy);
            let small = instance_io_limits(budget, CpuTier::Shared1x, 1, 32).unwrap();
            assert_eq!(small.write_bytes_per_sec, Some((pool << 20) / 32));
            let full = instance_io_limits(budget, CpuTier::Shared1x, 64, 32).unwrap();
            assert_eq!(full.write_bytes_per_sec, Some(ceiling << 20));
            assert_eq!(
                full.burst_write_bytes_per_sec,
                Some(budget.burst_write_bytes_per_sec)
            );
        }
    }

    #[test]
    fn custom_policy_controls_floors_and_bursts() {
        let mut policy = RootDiskIoPolicy {
            disk_io_hdd_sustained_mib_per_second: 1,
            disk_io_hdd_peak_mib_per_second: 1,
            disk_io_sustained_floor_kib_per_second: 1024,
            disk_io_peak_floor_kib_per_second: 1024,
            disk_io_sustained_iops_floor: 7,
            disk_io_peak_iops_floor: 7,
            disk_io_iops_burst_multiplier: 1,
            disk_io_iops_burst_seconds: 3600,
            disk_io_write_burst_seconds: 1,
            ..RootDiskIoPolicy::default()
        };
        assert_eq!(policy.validate(), Ok(()));
        let budget = RootPoolIoBudget::with_multiplier(RootIoStorageClass::Hdd, 2, policy);
        let limits = instance_io_limits(budget, CpuTier::Shared1x, 1, 1024).unwrap();
        assert_eq!(limits.total_iops, 7);
        assert_eq!(limits.burst_total_iops, 7);
        assert_eq!(limits.write_bytes_per_sec, Some(1 << 20));
        assert_eq!(limits.burst_write_bytes_per_sec, None);
        assert_eq!(limits.burst_seconds, 3600);
        assert_eq!(limits.write_burst_seconds, None);
        policy.disk_io_peak_floor_kib_per_second = 2048;
        let budget = RootPoolIoBudget::with_multiplier(RootIoStorageClass::Hdd, 2, policy);
        let limits = instance_io_limits(budget, CpuTier::Shared1x, 1, 1024).unwrap();
        assert_eq!(limits.burst_write_bytes_per_sec, Some(2 << 20));
        assert_eq!(limits.write_burst_seconds, Some(1));
        policy.disk_io_sustained_floor_kib_per_second = 1025;
        policy.disk_io_hdd_sustained_ceiling_mib_per_second = 1;
        assert!(
            policy
                .validate()
                .unwrap_err()
                .contains("disk_io_hdd_sustained_ceiling")
        );
        policy.disk_io_hdd_sustained_ceiling_mib_per_second = 2;
        policy.disk_io_iops_burst_seconds = 0;
        assert!(
            policy
                .validate()
                .unwrap_err()
                .contains("disk_io_iops_burst_seconds")
        );
    }

    #[test]
    fn older_instance_limits_omit_the_write_burst_target() {
        let older = serde_json::json!({
            "total_iops": 750,
            "burst_total_iops": 3000,
            "write_bytes_per_sec": 8_388_608,
            "burst_write_bytes_per_sec": 33_554_432,
            "burst_seconds": 10
        });
        let limits: InstanceIoLimits = serde_json::from_value(older.clone()).unwrap();
        assert_eq!(limits.write_burst_seconds, None);
        assert_eq!(serde_json::to_value(limits).unwrap(), older);
    }
}
