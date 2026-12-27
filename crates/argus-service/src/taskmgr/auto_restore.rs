use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::WAIT_TIMEOUT;
use windows::Win32::System::Threading::WaitForSingleObject;

use super::state::{Observation, Phase, Result};
use super::{INTERFACE, LAUNCHER, TaskmgrError, lock, machine, registry};
use crate::{security, util::Handle};

pub(super) const FILE: &str = "taskmgr-auto-restore.txt";
pub const AUTO_RESTORE_DEFAULT_SECONDS: u32 = 60;

pub const fn valid_interval(seconds: u32) -> bool {
    seconds >= 5 && seconds <= 86_400
}

fn parse_interval(value: &str) -> Option<u32> {
    value
        .trim()
        .parse()
        .ok()
        .filter(|&seconds| valid_interval(seconds))
}

pub(super) fn interval(dir: &Path) -> Option<u32> {
    let path = dir.join(FILE);
    let _file = security::protect_present(&path, dir).ok()?;
    let mut text = String::new();
    fs::File::open(path)
        .ok()?
        .take(16)
        .read_to_string(&mut text)
        .ok()?;
    parse_interval(&text)
}

pub(super) fn disable(dir: &Path) -> Result<()> {
    match fs::remove_file(dir.join(FILE)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn configure(seconds: u32) -> Result<()> {
    if !argus_core::privilege::is_elevated() {
        return Err(TaskmgrError::EnableNeedsAdmin);
    }
    let machine = machine()?;
    let dir = &machine.dir;
    let code = |code| TaskmgrError::service_code(code, Some(dir));
    let _parent = security::protect_directory(super::parent(dir)?, dir).map_err(code)?;
    let _dir = security::protect_directory(dir, dir).map_err(code)?;
    let _lock = lock(dir)?;
    if seconds == 0 {
        return disable(dir);
    }
    if !valid_interval(seconds) {
        return Err(TaskmgrError::NotAllowed);
    }
    let owner = crate::owner::owner(dir).map_err(code)?;
    active_replacement(&machine, &owner)?;
    registry::atomic_file(dir, FILE, seconds.to_string().as_bytes())
}

fn active_replacement(machine: &registry::Machine, owner: &str) -> Result<super::Value> {
    let record = machine.load()?.ok_or(TaskmgrError::NotAllowed)?;
    if record.phase != Phase::Active || record.owner != owner {
        return Err(TaskmgrError::NotAllowed);
    }
    Ok(record.replacement)
}

fn repair(dir: &Path, owner: &str, seconds: u32) -> Result<bool> {
    if registry::observe(registry::KEY)? != Observation::default() {
        return Ok(false);
    }
    let _lock = lock(dir)?;
    if interval(dir) != Some(seconds) || dir.join(super::probe::RECORD).exists() {
        return Ok(false);
    }
    let replacement = active_replacement(&registry::Machine::new(dir.into()), owner)?;
    let protect = |name| {
        security::protect_directory(&dir.join(name), dir)
            .map_err(|code| TaskmgrError::service_code(code, Some(dir)))
    };
    let _launcher = protect(LAUNCHER)?;
    let _interface = protect(INTERFACE)?;
    registry::restore_if_missing(&replacement)
}

pub(crate) fn watch(
    dir: PathBuf,
    owner: String,
    stop: Arc<Handle>,
) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("taskmgr-auto-restore".into())
        .spawn(move || {
            let mut setting = None;
            let mut next = Instant::now();
            let mut repair_failed = false;
            while unsafe { WaitForSingleObject(stop.0, 1_000) } == WAIT_TIMEOUT {
                let now = Instant::now();
                let current = interval(&dir);
                if setting != current {
                    setting = current;
                    next = now + Duration::from_secs(u64::from(current.unwrap_or(0)));
                    repair_failed = false;
                }
                if let Some(seconds) = setting
                    && now >= next
                {
                    next = now + Duration::from_secs(u64::from(seconds));
                    match repair(&dir, &owner, seconds) {
                        Ok(restored) => {
                            repair_failed = false;
                            if restored {
                                super::log_fixed(
                                    "Task Manager replacement automatically restored",
                                    "",
                                );
                            }
                        }
                        Err(error) if !repair_failed => {
                            repair_failed = true;
                            super::log_line(
                                "Task Manager replacement automatic restore failed",
                                &error,
                            );
                        }
                        Err(_) => {}
                    }
                }
            }
        })
}

#[cfg(test)]
mod tests {
    use super::parse_interval;

    #[test]
    fn automatic_recovery_interval_must_be_a_bounded_positive_integer() {
        for invalid in ["", "0", "4", "86401", "-5", "5.0", "30s"] {
            assert_eq!(parse_interval(invalid), None);
        }
        for valid in [5, 60, 86_400] {
            assert_eq!(parse_interval(&valid.to_string()), Some(valid));
        }
    }
}
