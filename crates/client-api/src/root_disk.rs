//! A rental's root disk: what a renter may choose, how its size affects the price and what a rental holds of the balance.
//! The backend, the host agent and `ghost` share these figures.

use serde::{Deserialize, Serialize};

/// A rental's root disk is at most this many times its size's standard one.
pub const MAX_ROOT_DISK_MULTIPLE: u64 = 4;

const GIB: u64 = 1 << 30;

/// The smallest root disk a size may have, before kind-specific minimums.
#[must_use]
pub const fn minimum_root_disk(standard_root_disk_bytes: u64) -> u64 {
    standard_root_disk_bytes.div_ceil(2)
}

/// Whether a disk is in the size's range and is standard, already held,
/// or a whole number of GiB.
#[must_use]
pub fn root_disk_allowed(standard: u64, disk: u64, held: Option<u64>) -> bool {
    (minimum_root_disk(standard)..=maximum_root_disk(standard).unwrap_or(u64::MAX)).contains(&disk)
        && (disk == standard || Some(disk) == held || disk.is_multiple_of(GIB))
}

/// The smaller presets, half and three quarters of standard rounded up
/// to whole GiB, omitting standard and duplicates.
#[must_use]
pub fn root_disk_discount_choices(standard: u64) -> Vec<u64> {
    let mut choices: Vec<_> = [2_u128, 3]
        .into_iter()
        .filter_map(|quarters| {
            let disk =
                (u128::from(standard) * quarters).div_ceil(4 * u128::from(GIB)) * u128::from(GIB);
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

/// `multiple` times the standard disk, rounded down to a whole GiB: the
/// disk `2x`, `3x` and `4x` name. `None` when that is not above standard.
#[must_use]
pub fn root_disk_multiple(standard_root_disk_bytes: u64, multiple: u64) -> Option<u64> {
    if multiple > MAX_ROOT_DISK_MULTIPLE {
        return None;
    }
    let disk = standard_root_disk_bytes.checked_mul(multiple)? / GIB * GIB;
    (disk > standard_root_disk_bytes).then_some(disk)
}

/// The disks above standard a size is offered with by default: 2, 3 and 4
/// times its standard disk, in whole GiB, each larger than the one before.
/// A renter may ask for any whole GiB up to [`MAX_ROOT_DISK_MULTIPLE`].
#[must_use]
pub fn root_disk_choices(standard_root_disk_bytes: u64) -> Vec<u64> {
    let mut choices: Vec<u64> = (2..=MAX_ROOT_DISK_MULTIPLE)
        .filter_map(|multiple| root_disk_multiple(standard_root_disk_bytes, multiple))
        .collect();
    choices.dedup();
    choices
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
    fn choices_are_whole_gib_above_standard() {
        assert_eq!(
            root_disk_choices(48 * GIB),
            [96 * GIB, 144 * GIB, 192 * GIB]
        );
        // 10.5 GiB and a KiB: 21, 31 and 42 GiB.
        let odd = 21 * GIB / 2 + 1024;
        assert_eq!(root_disk_choices(odd), [21 * GIB, 31 * GIB, 42 * GIB]);
        // A disk of 0.4 GiB has one choice, 1 GiB, at both 3x and 4x.
        assert_eq!(root_disk_choices(2 * GIB / 5), [GIB]);
        assert!(root_disk_choices(0).is_empty());
        assert!(root_disk_choices(GIB / 8).is_empty());
        assert_eq!(root_disk_multiple(48 * GIB, 1), None);
        assert_eq!(root_disk_multiple(48 * GIB, 5), None);
        for disk in root_disk_choices(odd) {
            assert!(disk <= maximum_root_disk(odd).unwrap());
        }
    }

    #[test]
    fn discounted_presets_round_up_and_deduplicate() {
        assert_eq!(root_disk_discount_choices(48 * GIB), [24 * GIB, 36 * GIB]);
        assert_eq!(
            root_disk_discount_choices(21 * GIB / 2 + 1024),
            [6 * GIB, 8 * GIB]
        );
        assert_eq!(root_disk_discount_choices(2 * GIB), [GIB]);
        assert!(root_disk_discount_choices(GIB / 2).is_empty());
        assert!(root_disk_discount_choices(0).is_empty());
        assert!(!root_disk_allowed(48 * GIB, 23 * GIB, None));
        assert!(!root_disk_allowed(48 * GIB, 24 * GIB + 1, None));
        assert!(root_disk_allowed(
            48 * GIB,
            24 * GIB + 1,
            Some(24 * GIB + 1)
        ));
        assert!(root_disk_allowed(48 * GIB, 36 * GIB, None));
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
