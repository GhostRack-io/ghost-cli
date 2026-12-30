//! A rental's root disk: what a renter may choose, how its size affects the price and what a rental holds of the balance.
//! The backend, the host agent and `ghost` share these figures.

use serde::{Deserialize, Serialize};

/// A rental's root disk is at most this many times its size's standard one.
pub const MAX_ROOT_DISK_MULTIPLE: u64 = 4;

/// Root disk size steps in bytes.
pub const ROOT_DISK_MIB: u64 = 1 << 20;
pub const THIN_ROOT_DISK_STEP: u64 = 4 * ROOT_DISK_MIB;

const GIB: u64 = 1 << 30;

/// The grid for new custom disk sizes and guest disks on this backend.
#[must_use]
pub const fn root_disk_step(backend: crate::hypervisor::StorageBackend) -> u64 {
    match backend {
        crate::hypervisor::StorageBackend::LvmThin => THIN_ROOT_DISK_STEP,
        crate::hypervisor::StorageBackend::PreallocatedFile => ROOT_DISK_MIB,
        crate::hypervisor::StorageBackend::Unknown => GIB,
    }
}

/// A whole storage step at or above the requested byte count.
#[must_use]
pub const fn align_root_disk_up(bytes: u64, step: u64) -> Option<u64> {
    bytes.div_ceil(step).checked_mul(step)
}

/// The smallest root disk a size may have, before kind-specific minimums.
#[must_use]
pub const fn minimum_root_disk(standard_root_disk_bytes: u64) -> u64 {
    standard_root_disk_bytes.div_ceil(2)
}

/// Whether a disk is in range and is standard, already held, or on the storage grid.
#[must_use]
pub fn root_disk_allowed(standard: u64, disk: u64, held: Option<u64>, step: u64) -> bool {
    (minimum_root_disk(standard)..=maximum_root_disk(standard).unwrap_or(u64::MAX)).contains(&disk)
        && (disk == standard || Some(disk) == held || disk.is_multiple_of(step))
}

/// Half and three quarters of standard, rounded up to the storage grid.
#[must_use]
pub fn root_disk_discount_choices(standard: u64, step: u64) -> Vec<u64> {
    let mut choices: Vec<_> = [2_u128, 3]
        .into_iter()
        .filter_map(|quarters| {
            let disk =
                (u128::from(standard) * quarters).div_ceil(4 * u128::from(step)) * u128::from(step);
            u64::try_from(disk).ok().filter(|disk| *disk < standard)
        })
        .collect();
    choices.dedup();
    choices
}

/// The largest root disk a size with the standard disk
/// `standard_root_disk_bytes` may have; `None` past 64 bits.
#[must_use]
pub const fn maximum_root_disk(standard_root_disk_bytes: u64) -> Option<u64> {
    standard_root_disk_bytes.checked_mul(MAX_ROOT_DISK_MULTIPLE)
}

/// `multiple` times the standard disk, rounded down to the storage grid
/// so it stays within the multiplier ceiling (including 2× for trials).
#[must_use]
pub fn root_disk_multiple(standard: u64, multiple: u64, step: u64) -> Option<u64> {
    if multiple > MAX_ROOT_DISK_MULTIPLE {
        return None;
    }
    let disk = standard.checked_mul(multiple)? / step * step;
    (disk > standard).then_some(disk)
}

/// The larger presets: two, three and four times the standard disk.
#[must_use]
pub fn root_disk_choices(standard: u64, step: u64) -> Vec<u64> {
    let mut choices: Vec<u64> = (2..=MAX_ROOT_DISK_MULTIPLE)
        .filter_map(|multiple| root_disk_multiple(standard, multiple, step))
        .collect();
    choices.dedup();
    choices
}

/// A disk label in the largest binary unit it fills, rounded once to
/// hundredths. Callers supply the spacing and format sub-MiB values.
#[must_use]
pub fn root_disk_size(bytes: u64, space: &str) -> Option<String> {
    let (unit, name) = [
        (1 << 60, "EiB"),
        (1 << 50, "PiB"),
        (1 << 40, "TiB"),
        (GIB, "GiB"),
        (ROOT_DISK_MIB, "MiB"),
    ]
    .into_iter()
    .find(|&(unit, _)| bytes >= unit)?;
    let unit = u128::from(unit);
    let scaled = (u128::from(bytes) * 100 + unit / 2) / unit;
    let fraction = format!("{:02}", scaled % 100);
    let digits = fraction.trim_end_matches('0');
    let dot = if digits.is_empty() { "" } else { "." };
    Some(format!("{}{dot}{digits}{space}{name}", scaled / 100))
}

/// A lossless --disk argument. A whole MiB needs at most ten decimal
/// places in GiB. A rounded label must never change a copied command.
#[must_use]
pub fn root_disk_argument(bytes: u64) -> String {
    if bytes == 0 || !bytes.is_multiple_of(ROOT_DISK_MIB) {
        return format!("{bytes}B");
    }
    if bytes < GIB {
        return format!("{}MiB", bytes / ROOT_DISK_MIB);
    }
    if bytes.is_multiple_of(GIB) {
        return format!("{}GiB", bytes / GIB);
    }
    let fraction = format!("{:010}", (bytes % GIB) * 10_000_000_000 / GIB);
    format!("{}.{}GiB", bytes / GIB, fraction.trim_end_matches('0'))
}

/// How a sold root disk is split between the guest and snapshot space.
/// The sub-step tail of a legacy sold size is never usable snapshot space.
#[derive(Clone, Copy, Debug)]
pub struct RootDiskSplit {
    pub sold: u64,
    pub step: u64,
}

impl RootDiskSplit {
    #[must_use]
    pub const fn padding(self) -> u64 {
        self.sold % self.step
    }

    /// Reserve usable for snapshots, excluding legacy alignment padding.
    #[must_use]
    pub const fn usable(self, reserve: u64) -> u64 {
        // Old roots could use a finer grid, so keep a real reserve of at
        // least one MiB even where it is smaller than the current step.
        if reserve % self.step == self.padding() {
            reserve - self.padding()
        } else {
            reserve
        }
    }

    #[must_use]
    pub const fn floor(self, bytes: u64) -> u64 {
        bytes / self.step * self.step
    }

    #[must_use]
    pub fn share(self, percent: u32) -> u64 {
        u64::try_from(u128::from(self.sold) * u128::from(percent) / 100).unwrap_or(u64::MAX)
    }

    #[must_use]
    pub fn percent(self, percent: u8) -> u64 {
        self.padding() + self.floor(self.share(u32::from(percent)))
    }

    #[must_use]
    pub fn default_reserve(self, percent: u32, minimum_mib: u32, maximum_percent: u32) -> u64 {
        let wanted = self
            .share(percent)
            .max(u64::from(minimum_mib) * ROOT_DISK_MIB)
            .min(self.share(maximum_percent));
        self.padding() + self.floor(wanted)
    }

    #[must_use]
    pub fn largest(self, minimum_guest: u64) -> u64 {
        let guest = align_root_disk_up(minimum_guest, self.step).unwrap_or(u64::MAX);
        self.padding() + self.floor(self.sold.saturating_sub(guest))
    }

    #[must_use]
    pub fn largest_fixed(self, minimum_guest: u64, maximum_percent: u8) -> u64 {
        self.floor(
            self.largest(minimum_guest)
                .min(self.percent(maximum_percent)),
        )
    }

    #[must_use]
    pub fn largest_percent(self, minimum_guest: u64, maximum_percent: u8) -> u8 {
        (0..=maximum_percent)
            .rev()
            .find(|percent| self.sold - self.percent(*percent) >= minimum_guest)
            .unwrap_or(0)
    }

    #[must_use]
    pub const fn fixed(self, bytes: u64) -> Option<u64> {
        match align_root_disk_up(bytes, self.step) {
            Some(bytes) => bytes.checked_add(self.padding()),
            None => None,
        }
    }
}

/// The monthly price of a byte of root disk above standard, as the exact
/// fraction the backend charges with: a quarter of the Shared 1x compute
/// price for the standard disk of a hardware thread.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RootDiskRate {
    pub microusd_numerator: u64,
    pub bytes_denominator: u64,
}

impl RootDiskRate {
    /// The rate of a capacity profile whose compute price is
    /// `compute_price_microusd` for `compute_vcpus` Shared 1x vCPUs, with
    /// `disk_bytes_per_vcpu` of standard disk each. `None` when either
    /// count is zero or their product passes 64 bits.
    #[must_use]
    pub fn new(
        compute_price_microusd: u64,
        compute_vcpus: u64,
        disk_bytes_per_vcpu: u64,
    ) -> Option<Self> {
        let bytes_denominator = compute_vcpus
            .checked_mul(disk_bytes_per_vcpu)?
            .checked_mul(4)?;
        (bytes_denominator > 0).then_some(Self {
            microusd_numerator: compute_price_microusd,
            bytes_denominator,
        })
    }

    /// The monthly price of `extra_bytes` above standard, rounded down once.
    #[must_use]
    pub fn price(self, extra_bytes: u64) -> Option<u64> {
        let price = (u128::from(self.microusd_numerator) * u128::from(extra_bytes))
            .checked_div(u128::from(self.bytes_denominator))?;
        u64::try_from(price).ok()
    }
}

/// The monthly adjustment to both base and full prices. The magnitude
/// is rounded down once, independent of the direction or previous disk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootDiskAdjustment {
    Extra(u64),
    Discount(u64),
}

impl RootDiskAdjustment {
    #[must_use]
    pub fn new(rate: Option<RootDiskRate>, standard: u64, sold: u64) -> Option<Self> {
        if standard == sold {
            return Some(Self::Extra(0));
        }
        let amount = rate?.price(standard.abs_diff(sold))?;
        Some(if sold < standard {
            Self::Discount(amount)
        } else {
            Self::Extra(amount)
        })
    }

    #[must_use]
    pub const fn apply(self, price: u64) -> Option<u64> {
        match self {
            Self::Extra(amount) => price.checked_add(amount),
            Self::Discount(amount) => price.checked_sub(amount),
        }
    }

    #[must_use]
    pub const fn extra(self) -> u64 {
        match self {
            Self::Extra(amount) => amount,
            Self::Discount(_) => 0,
        }
    }

    #[must_use]
    pub const fn discount(self) -> u64 {
        match self {
            Self::Discount(amount) => amount,
            Self::Extra(_) => 0,
        }
    }
}

/// The monthly price of `extra_bytes` of root disk above standard:
/// `floor(H × extra / (4 × D × d))` for the compute price `H` of `D` Shared
/// 1x vCPUs with `d` bytes of standard disk each. `None` when it cannot be
/// worked out in 64 bits; no extra costs nothing.
#[must_use]
pub fn root_disk_extra_price(
    compute_price_microusd: u64,
    compute_vcpus: u64,
    disk_bytes_per_vcpu: u64,
    extra_bytes: u64,
) -> Option<u64> {
    if extra_bytes == 0 {
        return Some(0);
    }
    RootDiskRate::new(compute_price_microusd, compute_vcpus, disk_bytes_per_vcpu)?
        .price(extra_bytes)
}

/// A larger root disk an offering can be rented with now.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RootDiskOption {
    pub root_disk_bytes: u64,
    /// What it adds to the base price and to the price at full CPU.
    pub extra_microusd_per_month: u64,
    /// What it adds to the offering's `balance_reservation_microusd`.
    pub extra_reservation_microusd: u64,
    /// Whether a local backup of it fits on every host of the offering.
    #[serde(default)]
    pub local_backups: bool,
}

/// The days of the billing month a base price is stated for.
const BILLING_MONTH_DAYS: u128 = 30;

/// The balance an instance holds while it exists, apart from its address or
/// gateway: `days` of its base price (`base × days / 30`, rounded up to a
/// whole micro-USD), and no less than `minimum`.
#[must_use]
pub fn instance_balance_reservation_microusd(
    minimum: u64,
    days: u32,
    base_price_microusd_per_month: u64,
) -> u64 {
    let held =
        (u128::from(base_price_microusd_per_month) * u128::from(days)).div_ceil(BILLING_MONTH_DAYS);
    u64::try_from(held).unwrap_or(u64::MAX).max(minimum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_preserve_exact_fractional_sizes() {
        let standard = 6400 * ROOT_DISK_MIB;
        for step in [ROOT_DISK_MIB, THIN_ROOT_DISK_STEP] {
            assert_eq!(
                root_disk_discount_choices(standard, step),
                [3200 * ROOT_DISK_MIB, 4800 * ROOT_DISK_MIB]
            );
            assert_eq!(
                root_disk_choices(standard, step),
                [2 * standard, 3 * standard, 4 * standard]
            );
            assert_eq!(
                root_disk_discount_choices(standard + 1, step),
                [3200 * ROOT_DISK_MIB + step, 4800 * ROOT_DISK_MIB + step]
            );
            assert_eq!(
                root_disk_choices(standard + 1, step),
                [2 * standard, 3 * standard, 4 * standard]
            );
            assert_eq!(root_disk_multiple(standard, 1, step), None);
            assert_eq!(root_disk_multiple(standard, 5, step), None);
            assert_eq!(root_disk_multiple(u64::MAX, 2, step), None);
            assert!(root_disk_discount_choices(step, step).is_empty());
            assert_eq!(root_disk_discount_choices(2 * step, step), [step]);
            assert_eq!(root_disk_choices(step.div_ceil(2), step), [step, 2 * step]);
            assert!(root_disk_choices(0, step).is_empty());
            assert!(!root_disk_allowed(
                standard,
                3199 * ROOT_DISK_MIB,
                None,
                step
            ));
            assert!(!root_disk_allowed(
                standard,
                3200 * ROOT_DISK_MIB + 1,
                None,
                step
            ));
            assert!(root_disk_allowed(
                standard,
                3200 * ROOT_DISK_MIB + 1,
                Some(3200 * ROOT_DISK_MIB + 1),
                step
            ));
        }
        let custom = 3277 * ROOT_DISK_MIB;
        assert!(root_disk_allowed(standard, custom, None, ROOT_DISK_MIB));
        assert!(!root_disk_allowed(
            standard,
            custom,
            None,
            THIN_ROOT_DISK_STEP
        ));
        assert_eq!(
            align_root_disk_up(custom, THIN_ROOT_DISK_STEP),
            Some(3280 * ROOT_DISK_MIB)
        );
        assert_eq!(align_root_disk_up(u64::MAX, THIN_ROOT_DISK_STEP), None);
        assert_eq!(
            root_disk_size(3200 * ROOT_DISK_MIB, " ").as_deref(),
            Some("3.13 GiB")
        );
        assert_eq!(
            root_disk_size(4800 * ROOT_DISK_MIB, "").as_deref(),
            Some("4.69GiB")
        );
        assert_eq!(root_disk_size(custom, " ").as_deref(), Some("3.2 GiB"));
        assert_eq!(
            root_disk_size(8756 * ROOT_DISK_MIB, " ").as_deref(),
            Some("8.55 GiB")
        );
        assert_eq!(root_disk_size(1536 * GIB, " ").as_deref(), Some("1.5 TiB"));
        assert_eq!(root_disk_argument(4800 * ROOT_DISK_MIB), "4.6875GiB");
        assert_eq!(root_disk_argument(custom), "3.2001953125GiB");
        assert_eq!(root_disk_argument(GIB + 1), "1073741825B");
    }

    #[test]
    fn the_extra_is_a_quarter_of_the_compute_price_per_standard_disk() {
        // $10 for one vCPU with 48 GiB: each 48 GiB more is $2.50.
        let price = |extra| root_disk_extra_price(10_000_000, 1, 48 * GIB, extra);
        assert_eq!(price(0), Some(0));
        assert_eq!(price(48 * GIB), Some(2_500_000));
        assert_eq!(price(96 * GIB), Some(5_000_000));
        assert_eq!(price(144 * GIB), Some(7_500_000));
        assert_eq!(price(GIB), Some(10_000_000 / 192));
        // A whole-host total for 16 vCPUs costs the same per GiB.
        assert_eq!(
            root_disk_extra_price(160_000_000, 16, 48 * GIB, 48 * GIB),
            Some(2_500_000)
        );
        // Rounded down once.
        assert_eq!(root_disk_extra_price(7, 1, 1, 1), Some(1));
        assert_eq!(root_disk_extra_price(1, 0, 1, 1), None);
        assert_eq!(root_disk_extra_price(1, u64::MAX, 2, 1), None);
        assert_eq!(root_disk_extra_price(u64::MAX, 1, 1, u64::MAX), None);
        assert_eq!(root_disk_extra_price(1, 0, 0, 0), Some(0));
    }

    #[test]
    fn a_reservation_rounds_up_and_keeps_the_minimum() {
        assert_eq!(instance_balance_reservation_microusd(5, 7, 0), 5);
        assert_eq!(instance_balance_reservation_microusd(0, 7, 100), 24);
        assert_eq!(
            instance_balance_reservation_microusd(0, 60, u64::MAX),
            u64::MAX
        );
    }
}
