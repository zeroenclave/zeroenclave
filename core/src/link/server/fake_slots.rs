//! Slots in memory for PackStore tests, without tunnel and HTTP. Any single request can be made
//! to fail, before or after the server has done the work.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::client::{HeaderExtra, Info, OpenInfo, Report};
use super::packstore::Slots;
use super::{ServerError, ServerResult, ENTRY_LEN, HEADER_REGION, SLOT};

type Version = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The request never arrives.
    Before,
    /// Done, but the answer gets lost.
    After,
}

#[derive(Default)]
pub struct Disk {
    pub versions: Vec<u64>,
    pub epoch: u64,
    pub data: BTreeMap<u64, Arc<Vec<u8>>>,
    pub entry: Option<Vec<u8>>,
    pub limit: u64,
    pub now: u64,
    /// Changing requests so far, and all.
    pub count: u64,
    pub fault: Option<(u64, Fault)>,
    pub reports: Vec<u64>,
    pub reads: BTreeMap<u64, u64>,
    /// After a purge every link key is void.
    pub purge: Option<Vec<u8>>,
}

/// The server's disk, shared by all devices.
#[derive(Clone)]
pub struct MemorySlots(pub Arc<Mutex<Disk>>);

impl MemorySlots {
    pub fn new(slots: usize) -> Self {
        Self(Arc::new(Mutex::new(Disk {
            versions: vec![0; slots],
            epoch: 1,
            limit: 1 << 40,
            now: 1_796_083_200_000,
            ..Disk::default()
        })))
    }

    pub fn disk(&self) -> std::sync::MutexGuard<'_, Disk> {
        self.0.lock().unwrap()
    }

    pub fn pass_time(&self, ms: u64) {
        self.disk().now += ms;
    }

    fn version(d: &Disk, slot: u64) -> Version {
        let mut v = [0; 16];
        v[..8].copy_from_slice(&d.epoch.to_be_bytes());
        v[8..].copy_from_slice(&d.versions[slot as usize].to_be_bytes());
        v
    }

    fn call<T>(&self, f: impl FnOnce(&mut Disk) -> ServerResult<T>) -> ServerResult<T> {
        let mut d = self.disk();
        d.count += 1;
        let fault = d.fault.filter(|(at, _)| *at == d.count).map(|(_, f)| f);
        if fault == Some(Fault::Before) {
            return Err(ServerError::Unavailable);
        }
        let r = if d.purge.is_some() {
            Err(ServerError::Locked)
        } else {
            f(&mut d)
        };
        if fault == Some(Fault::After) {
            return Err(ServerError::Unavailable);
        }
        r
    }
}

impl Slots for MemorySlots {
    fn now(&self) -> u64 {
        self.disk().now
    }

    fn info(&self) -> ServerResult<Info> {
        self.call(|d| {
            Ok(Info {
                init: d.entry.is_some(),
                addresses: vec![],
                pins: vec![],
                version: "1.0.0".into(),
                open: Some(OpenInfo {
                    slots: d.versions.len() as u64,
                    target: d.versions.len() as u64,
                    reserved: 0,
                    room: true,
                }),
            })
        })
    }

    fn entry(&self) -> ServerResult<Option<Vec<u8>>> {
        self.call(|d| Ok(d.entry.clone()))
    }

    fn stat(&self, from: u64, n: u64) -> ServerResult<Vec<Version>> {
        self.call(|d| {
            if from + n > d.versions.len() as u64 {
                return Err(ServerError::NotAllowed);
            }
            Ok((from..from + n).map(|s| Self::version(d, s)).collect())
        })
    }

    fn read(&self, slot: u64) -> ServerResult<(Vec<u8>, Version)> {
        self.call(|d| {
            *d.reads.entry(slot).or_default() += 1;
            let len = if slot < 2 { HEADER_REGION } else { SLOT };
            let data = d.data.get(&slot).map(|d| d.to_vec());
            let data = data.unwrap_or_else(|| vec![slot as u8; len]);
            Ok((data, Self::version(d, slot)))
        })
    }

    fn write(
        &self,
        slot: u64,
        expected: &Version,
        data: Vec<u8>,
        extra: HeaderExtra,
    ) -> ServerResult<Version> {
        self.call(|d| {
            let now = Self::version(d, slot);
            if now != *expected {
                return Err(ServerError::Stale(now));
            }
            assert_eq!(data.len(), if slot < 2 { HEADER_REGION } else { SLOT });
            d.data.insert(slot, Arc::new(data));
            d.versions[slot as usize] += 1;
            if let Some(e) = extra.entry {
                assert!(slot < 2 && (e.is_empty() || e.len() == ENTRY_LEN));
                d.entry = Some(e).filter(|e| !e.is_empty());
            }
            Ok(Self::version(d, slot))
        })
    }

    fn scrub(&self, slot: u64, expected: &Version) -> ServerResult<Version> {
        self.call(|d| {
            let now = Self::version(d, slot);
            if now != *expected {
                return Err(ServerError::Stale(now));
            }
            d.data.remove(&slot);
            d.versions[slot as usize] += 1;
            Ok(Self::version(d, slot))
        })
    }

    fn grow(&self, slots: u64) -> ServerResult<u64> {
        self.call(|d| {
            if slots > d.limit {
                return Err(ServerError::NoSpace);
            }
            if slots < d.versions.len() as u64 {
                return Err(ServerError::NotAllowed);
            }
            d.versions.resize(slots as usize, 0);
            Ok(slots)
        })
    }

    fn report(&self, report: &Report) -> ServerResult<()> {
        self.call(|d| {
            d.reports.push(report.used);
            Ok(())
        })
    }

    fn close(&self) {}

    fn purge(&self, order: &[u8]) -> ServerResult<()> {
        self.call(|d| {
            d.entry = None;
            d.data.clear();
            d.purge = Some(order.to_vec());
            Ok(())
        })
    }

    fn purge_order(&self) -> ServerResult<Option<Vec<u8>>> {
        Ok(self.disk().purge.clone())
    }
}
