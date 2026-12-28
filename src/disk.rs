//! `--disk`: a root disk above the size's standard one, on `ghost instance
//! create`, `move` and `upgrade`.

use anyhow::Result;
use ghostrack_client_api::root_disk::{
    MAX_ROOT_DISK_MULTIPLE, maximum_root_disk, root_disk_multiple,
};
use ghostrack_client_api::website::{InstanceUpgradeView, OfferingView};
use uuid::Uuid;

use crate::{pretty, typed_refusal};

/// The root disk a command names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DiskSize {
    /// `2x`, `3x` or `4x` of the size's standard disk.
    Multiple(u64),
    /// A whole number of GiB, in bytes.
    Bytes(u64),
    /// What a website request names, in bytes: the backend checks it.
    Approved(u64),
}

pub(crate) fn parse_disk_size(value: &str) -> Result<DiskSize, String> {
    let invalid = || format!("{value} is not a disk size; write 2x, 3x, 4x or one such as 96GiB");
    let text = value.trim();
    if let Some(multiple) = text.strip_suffix(['x', 'X']) {
        return multiple
            .parse()
            .ok()
            .filter(|multiple| (2..=MAX_ROOT_DISK_MULTIPLE).contains(multiple))
            .map(DiskSize::Multiple)
            .ok_or_else(invalid);
    }
    let bytes = crate::parse_size(text).map_err(|_| invalid())?;
    if bytes == 0 || !bytes.is_multiple_of(1 << 30) {
        return Err("the root disk must be a whole number of GiB".to_owned());
    }
    Ok(DiskSize::Bytes(bytes))
}

/// The flag that names `bytes` again.
pub(crate) fn disk_flag(bytes: u64) -> String {
    format!(" --disk {}GiB", bytes >> 30)
}

/// A rental's root disk with what it adds a month to the base price and to
/// the price at full CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RentalDisk {
    pub(crate) bytes: u64,
    pub(crate) extra_microusd_per_month: Option<u64>,
}

impl RentalDisk {
    pub(crate) fn above_standard(self, offering: &OfferingView) -> Option<u64> {
        (self.bytes > offering.root_disk_bytes).then_some(self.bytes)
    }
}

/// The disk `size` names of a size whose standard disk is `standard`,
/// refused outside its range as the backend refuses it.
fn within_range(size: DiskSize, standard: u64) -> Result<u64> {
    let maximum = maximum_root_disk(standard).unwrap_or(u64::MAX);
    let bytes = match size {
        DiskSize::Multiple(multiple) => root_disk_multiple(standard, multiple),
        DiskSize::Bytes(bytes) | DiskSize::Approved(bytes) => Some(bytes),
    };
    bytes
        .filter(|bytes| (standard..=maximum).contains(bytes))
        .ok_or_else(|| {
            typed_refusal(
                "invalid_request",
                format!(
                    "this size takes a root disk of {} to {}",
                    pretty::binary_size(standard),
                    pretty::binary_size(maximum)
                ),
            )
        })
}

/// Resolve the named disk, checking current capacity unless the backend
/// can replay an explicitly keyed submission before checking its capacity.
pub(crate) fn rental_disk(
    offering: &OfferingView,
    size: DiskSize,
    host: Option<Uuid>,
    keyed_submission: bool,
) -> Result<RentalDisk> {
    let bytes = within_range(size, offering.root_disk_bytes)?;
    let largest = offering.largest_root_disk(host);
    let extra_microusd_per_month = offering.root_disk_extra(bytes);
    if keyed_submission || (bytes <= largest && extra_microusd_per_month.is_some()) {
        Ok(RentalDisk {
            bytes,
            extra_microusd_per_month,
        })
    } else {
        Err(typed_refusal(
            "capacity_unavailable",
            format!(
                "no host of this offering has room for a {} root disk now; the largest is {}",
                pretty::binary_size(bytes),
                pretty::binary_size(largest)
            ),
        ))
    }
}

/// The disk `size` names of the size `offering_id` of an instance's
/// `upgrades`; a multiple needs the size listed with its standard disk.
pub(crate) fn upgrade_disk(
    upgrades: Option<&[InstanceUpgradeView]>,
    offering_id: &str,
    size: DiskSize,
) -> Result<u64> {
    let standard = upgrades
        .into_iter()
        .flatten()
        .find(|row| row.offering_id == offering_id)
        .and_then(|row| row.standard_root_disk_bytes);
    match (size, standard) {
        (size, Some(standard)) => within_range(size, standard),
        (DiskSize::Bytes(bytes) | DiskSize::Approved(bytes), None) => Ok(bytes),
        (DiskSize::Multiple(_), None) => Err(typed_refusal(
            "offering_unavailable",
            "the standard disk of this size is not listed right now; give --disk in GiB".to_owned(),
        )),
    }
}

/// The entry of `upgrades` a resize to `offering_id` takes: at `disk`, or
/// without one at the disk it gives, the larger of the instance's `held`
/// and the size's standard one.
pub(crate) fn upgrade_row<'a>(
    upgrades: &'a [InstanceUpgradeView],
    offering_id: &str,
    disk: Option<u64>,
    held: u64,
) -> Option<&'a InstanceUpgradeView> {
    upgrades.iter().find(|row| {
        row.offering_id == offering_id
            && match (disk, row.standard_root_disk_bytes) {
                (Some(disk), _) => row.root_disk_bytes == disk,
                (None, Some(standard)) => row.root_disk_bytes == held.max(standard),
                (None, None) => true,
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    #[test]
    fn a_disk_size_is_a_multiple_or_whole_gib() {
        assert_eq!(parse_disk_size("2x"), Ok(DiskSize::Multiple(2)));
        assert_eq!(parse_disk_size("4X"), Ok(DiskSize::Multiple(4)));
        assert_eq!(parse_disk_size("96GiB"), Ok(DiskSize::Bytes(96 * GIB)));
        assert_eq!(parse_disk_size("1TiB"), Ok(DiskSize::Bytes(1024 * GIB)));
        for invalid in ["1x", "5x", "x", "0", "1.5GiB", "512MiB", "large"] {
            assert!(parse_disk_size(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn a_multiple_is_whole_gib_of_the_standard_disk() {
        assert_eq!(
            within_range(DiskSize::Multiple(3), 48 * GIB).unwrap(),
            144 * GIB
        );
        assert_eq!(
            within_range(DiskSize::Multiple(3), 21 * GIB / 2).unwrap(),
            31 * GIB
        );
        for bytes in [47 * GIB, 193 * GIB] {
            let refused = within_range(DiskSize::Bytes(bytes), 48 * GIB).unwrap_err();
            assert_eq!(
                refused.to_string(),
                "this size takes a root disk of 48 GiB to 192 GiB"
            );
        }
    }
}
