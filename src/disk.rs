//! `--disk`: a root disk sized for the rental, on `ghost instance
//! create`, `move` and `upgrade`.

use anyhow::Result;
use ghostrack_client_api::root_disk::{
    MAX_ROOT_DISK_MULTIPLE, ROOT_DISK_MIB, RootDiskAdjustment, THIN_ROOT_DISK_STEP,
    align_root_disk_up, maximum_root_disk, minimum_root_disk, root_disk_argument,
    root_disk_multiple, root_disk_step,
};
use ghostrack_client_api::website::{ContainerRuntime, InstanceUpgradeView, OfferingView};
use uuid::Uuid;

use crate::{pretty, typed_refusal};

/// The root disk a command names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DiskSize {
    /// `2x`, `3x` or `4x` of the size's standard disk.
    Multiple(u64),
    /// A positive human size, rounded up to a byte before storage resolution.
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
    let bytes =
        crate::parse_binary_size(text, crate::SizePrecision::CeilByte).map_err(|_| invalid())?;
    if bytes == 0 {
        return Err(invalid());
    }
    Ok(DiskSize::Bytes(bytes))
}

/// The flag that names `bytes` again.
pub(crate) fn disk_flag(bytes: u64) -> String {
    format!(" --disk {}", root_disk_argument(bytes))
}

impl DiskSize {
    /// A value requiring storage information before it can be submitted.
    pub(crate) fn needs_step(self) -> bool {
        match self {
            Self::Multiple(_) => true,
            Self::Bytes(bytes) => !bytes.is_multiple_of(THIN_ROOT_DISK_STEP),
            Self::Approved(_) => false,
        }
    }

    /// A query may name a whole MiB before the backend aligns it to its grid.
    pub(crate) fn query_bytes(self) -> Option<u64> {
        match self {
            Self::Multiple(_) => None,
            Self::Bytes(bytes) => align_root_disk_up(bytes, ROOT_DISK_MIB),
            Self::Approved(bytes) => Some(bytes),
        }
    }
}

/// A rental's root disk with its monthly adjustment to the base price and to
/// the price at full CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RentalDisk {
    pub(crate) bytes: u64,
    pub(crate) adjustment: Option<RootDiskAdjustment>,
}

/// The disk `size` names of a size whose standard disk is `standard`,
/// refused outside its range as the backend refuses it.
fn within_range(size: DiskSize, standard: u64, held: Option<u64>, step: u64) -> Result<u64> {
    let maximum = maximum_root_disk(standard).unwrap_or(u64::MAX);
    let minimum = minimum_root_disk(standard);
    let bytes = match size {
        DiskSize::Multiple(multiple) => root_disk_multiple(standard, multiple, step),
        DiskSize::Approved(bytes) => Some(bytes),
        DiskSize::Bytes(bytes) if bytes == standard || Some(bytes) == held => Some(bytes),
        DiskSize::Bytes(bytes) => align_root_disk_up(bytes, step),
    };
    bytes
        .filter(|bytes| (minimum..=maximum).contains(bytes))
        .ok_or_else(|| {
            typed_refusal(
                "invalid_request",
                format!(
                    "this size takes a root disk of {} to {}",
                    pretty::root_disk_size(minimum),
                    pretty::root_disk_size(maximum)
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
    runtime: ContainerRuntime,
    keyed_submission: bool,
) -> Result<RentalDisk> {
    let bytes = within_range(
        size,
        offering.root_disk_bytes,
        None,
        root_disk_step(offering.root_storage_backend),
    )?;
    let largest = offering.root_disk_max_for(runtime, host);
    let adjustment = offering.root_disk_adjustment(bytes);
    if keyed_submission || (largest.is_some_and(|largest| bytes <= largest) && adjustment.is_some())
    {
        Ok(RentalDisk { bytes, adjustment })
    } else {
        Err(typed_refusal(
            "capacity_unavailable",
            format!(
                "no host of this offering has room for a {} root disk now; the largest is {}",
                pretty::root_disk_size(bytes),
                pretty::root_disk_size(largest.unwrap_or_default())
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
    held: Option<u64>,
) -> Result<u64> {
    let row = upgrades
        .into_iter()
        .flatten()
        .find(|row| row.offering_id == offering_id);
    let standard = row.and_then(|row| row.standard_root_disk_bytes);
    let step = row
        .and_then(|row| row.root_disk_step_bytes)
        .filter(|step| *step > 0);
    match (size, standard, step) {
        (DiskSize::Approved(bytes), _, _) => Ok(bytes),
        (size, Some(standard), Some(step)) => within_range(size, standard, held, step),
        (DiskSize::Multiple(multiple), Some(standard), None) => {
            within_range(DiskSize::Multiple(multiple), standard, held, 1 << 30)
        }
        (DiskSize::Bytes(bytes), _, _)
            if Some(bytes) == held || Some(bytes) == standard || !size.needs_step() =>
        {
            Ok(bytes)
        }
        _ => Err(typed_refusal(
            "offering_unavailable",
            "the offering's root disk sizes are not listed right now".to_owned(),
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
    fn a_disk_size_accepts_decimal_binary_units() {
        assert_eq!(parse_disk_size("2x"), Ok(DiskSize::Multiple(2)));
        assert_eq!(parse_disk_size("4X"), Ok(DiskSize::Multiple(4)));
        assert_eq!(parse_disk_size("96GiB"), Ok(DiskSize::Bytes(96 * GIB)));
        assert_eq!(parse_disk_size("1TiB"), Ok(DiskSize::Bytes(1024 * GIB)));
        assert_eq!(parse_disk_size("1.5GiB"), Ok(DiskSize::Bytes(3 * GIB / 2)));
        assert_eq!(parse_disk_size("512MiB"), Ok(DiskSize::Bytes(512 << 20)));
        for step in [ROOT_DISK_MIB, THIN_ROOT_DISK_STEP] {
            let resolved = |text| {
                within_range(parse_disk_size(text).unwrap(), 6400 << 20, None, step).unwrap()
            };
            let bytes = resolved("3.2GiB");
            assert_eq!(bytes, resolved("3277MiB"));
            assert_eq!(bytes, resolved("3276.999999999999MiB"));
            assert_eq!(bytes, resolved(&disk_flag(bytes)[8..]));
            assert_eq!(
                bytes,
                if step == ROOT_DISK_MIB {
                    3277 << 20
                } else {
                    3280 << 20
                }
            );
        }
        for invalid in ["1x", "5x", "x", "0", "0.0MiB", "3..2GiB", "large"] {
            assert!(parse_disk_size(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn a_multiple_uses_the_server_storage_step() {
        assert_eq!(
            within_range(DiskSize::Multiple(3), 48 * GIB, None, ROOT_DISK_MIB).unwrap(),
            144 * GIB
        );
        assert_eq!(
            within_range(DiskSize::Multiple(3), 21 * GIB / 2, None, ROOT_DISK_MIB).unwrap(),
            63 * GIB / 2
        );
        for bytes in [23 * GIB, 193 * GIB] {
            let refused =
                within_range(DiskSize::Bytes(bytes), 48 * GIB, None, ROOT_DISK_MIB).unwrap_err();
            assert_eq!(
                refused.to_string(),
                "this size takes a root disk of 24 GiB to 192 GiB"
            );
        }
    }

    #[test]
    fn a_held_off_grid_disk_and_a_fractional_request_select_different_quotes() {
        let held = 3277 * ROOT_DISK_MIB;
        let standard = 6400 * ROOT_DISK_MIB;
        for (text, resolved) in [("3277MiB", held), ("3276.5MiB", 3280 * ROOT_DISK_MIB)] {
            let size = parse_disk_size(text).unwrap();
            assert_eq!(size.query_bytes(), Some(held));
            assert_eq!(
                within_range(size, standard, Some(held), THIN_ROOT_DISK_STEP).unwrap(),
                resolved
            );
        }
    }
}
