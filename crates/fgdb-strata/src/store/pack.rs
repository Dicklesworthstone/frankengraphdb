//! Commit packs: many immutable store objects in one durable file (fgdb-79kyi).
//!
//! A publication batch that stages at least [`PACK_MIN_OBJECTS`] objects
//! writes them as ONE pack instead of one file each, so a bulk commit costs
//! one inode sync, one read-back and one rename instead of one of each per
//! touched family. On Apple platforms every sync is an `F_FULLFSYNC`: a
//! 456k-row load wrote 32,478 objects and spent 86 s of its 79 s wall in the
//! kernel. Reads benefit the same way: an open walks every object, and a pack
//! is read whole once instead of a few hundred files one at a time.
//!
//! **THE PACK IS A LOCATION, NOT AN AUTHORITY.** Every object keeps its
//! content identity, and every read path still re-derives it from the bytes it
//! got. A pack's name and table only say where to look, exactly as a loose
//! object's path does (doctrine 5). A damaged table can make an object
//! unfindable or point at the wrong bytes; both surface as the same lost or
//! mismatched object a damaged loose file would.
//!
//! Layout (version 1), little-endian:
//!
//! ```text
//! magic "FGPK" | version u16 | reserved u16 (0) | count u32
//! count x { id [u8; 32] | offset u64 | len u32 }
//! the objects' bytes, in table order, back to back to the end of the file
//! ```
//!
//! A table is admitted only in that exact canonical shape: the first object
//! starts right after the table, each starts where the previous ended, and the
//! last ends at the end of the file. A pack is named by the BLAKE3 hash of its
//! complete bytes, so two batches never publish different bytes under one name.
//!
//! Already packed members can be reused after a fresh identity/byte check,
//! inode sync and durable reread, grouped by physical pack. Publication still
//! completes the directory barrier before issuing any receipts. The original
//! complete-pack target, if present, keeps its ordinary equality/refusal check;
//! deduplication cannot silently repair it by choosing a different grouping.
//!
//! New members of small batches (an ordinary transaction's handful of objects)
//! stay loose: their sync count is already small, and loose files are what the
//! existing crash and damage tooling addresses by path. An existing loose
//! target keeps its ordinary verification even when a packed copy is available.

use super::{StoreError, read_bounded};
use crate::tiered::memory::{MemoryCharge, MemoryError, MemoryPool};
use asupersync::fs::{Vfs, VfsFile};
use asupersync::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use fgdb_types::StorageReadCx;
use fgdb_types::ids::ObjectId;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

/// Subdirectory of the block directory holding packs.
pub const PACK_DIR: &str = "packs";

/// The noncanonical name a pack is written under before it is synced, read
/// back and renamed. Only the publication-permit owner touches it.
pub(super) const PACK_STAGING_FILE: &str = ".pack-staging";

const PACK_MAGIC: [u8; 4] = *b"FGPK";
const PACK_VERSION: u16 = 1;
const HEADER_BYTES: usize = 12;
const ENTRY_BYTES: usize = 44;

const DISCOVERY_FILE_BYTES: usize = 4096;
const DISCOVERY_INDEX_OVERHEAD: usize = 64;

// The raw table and decoded entries coexist until index insertion completes.
const DISCOVERY_DECODE_ENTRY_BYTES: usize = 2 * (ENTRY_BYTES + size_of::<(ObjectId, u64, u32)>());

fn discovery_memory(error: MemoryError) -> StoreError {
    StoreError::Extent(super::ExtentError::Memory(error))
}

fn discovery_path_bytes(path: &Path) -> Result<usize, StoreError> {
    path.as_os_str()
        .len()
        .checked_mul(4)
        .and_then(|bytes| bytes.checked_add(DISCOVERY_FILE_BYTES))
        .ok_or_else(|| discovery_memory(MemoryError::SizeOverflow))
}

struct AdmittedTable {
    len: u64,
    objects: PackEntries,
    retained: Option<MemoryCharge>,
    // Decoded entries drop before this temporary reservation.
    _workspace: Option<MemoryCharge>,
}

/// Object identity, byte offset and byte length in canonical pack order.
type PackEntries = Vec<(ObjectId, u64, u32)>;

/// The fewest objects one batch flush packs. Below it, objects stay loose.
pub const PACK_MIN_OBJECTS: usize = 64;

/// A batch flushes once its unflushed objects reach this many bytes, so one
/// pack (and the memory holding a batch's staged bytes) stays bounded.
pub(super) const PACK_TARGET_BYTES: usize = 64 << 20;

/// The largest pack this store reads. Writers stay far below it: a flush
/// starts at [`PACK_TARGET_BYTES`] and adds at most one object.
pub(super) const MAX_PACK_BYTES: u64 = 256 << 20;

/// The most entries a pack table may declare. Even at the byte ceiling a
/// table this long leaves no room for payload; it only bounds the allocation
/// a damaged count could request.
const MAX_PACK_OBJECTS: u64 = MAX_PACK_BYTES / ENTRY_BYTES as u64;

/// Bytes of whole packs kept resident between reads. An open walks every
/// object once, in root order, which visits each commit's pack once per
/// family; a resident pack serves all of those visits from one read. Only a
/// spent pack (every object served at least once) is evicted to admit
/// another, and once no spent pack is left the rest are read one object at a
/// time. Evicting a pack still being walked instead would make a walk over
/// more pack bytes than the budget reload a whole pack for almost every
/// object it reads.
const PACK_CACHE_BYTES: usize = 256 << 20;

/// Whether `size` more resident bytes stay within the budget.
fn fits(resident: usize, size: usize) -> bool {
    resident
        .checked_add(size)
        .is_some_and(|total| total <= PACK_CACHE_BYTES)
}

/// Where one packed object's bytes are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Location {
    pack: u32,
    /// The object's position in its pack's table.
    entry: u32,
    offset: u64,
    len: u32,
}

impl Location {
    pub(super) fn len(self) -> u64 {
        u64::from(self.len)
    }
}

/// The copies of one object this index knows, newest first.
pub(super) enum Located {
    None,
    One(Location),
    Several(Vec<Location>),
    Buffered {
        index: Arc<BufferedLocations>,
        range: std::ops::Range<usize>,
    },
}

impl Located {
    pub(super) fn iter(&self) -> impl Iterator<Item = Location> + '_ {
        let mut at = 0;
        std::iter::from_fn(move || {
            let location = match self {
                Self::None => None,
                Self::One(location) => (at == 0).then_some(*location),
                Self::Several(locations) => locations.get(at).copied(),
                Self::Buffered { index, range } => {
                    index.entries[range.clone()].get(at).map(|entry| entry.1)
                }
            };
            at += 1;
            location
        })
    }
}

/// Sorted storage used only by bounded discovery. A duplicate lookup can
/// keep the original admitted array alive across copy retries, even when a
/// later pack replaces the current index.
pub(super) struct BufferedLocations {
    entries: Vec<(ObjectId, Location)>,
    _charge: MemoryCharge,
}

impl BufferedLocations {
    fn first(&self, id: ObjectId) -> usize {
        self.entries.partition_point(|(key, _)| key.0 < id.0)
    }
}

/// Indexed member locations grouped under one physical file. These are hints,
/// never durability receipts: publication must read the current file, validate
/// this table and the offered plaintext, sync it and verify its durable bytes.
pub(super) struct ReusePack {
    pub(super) path: PathBuf,
    len: u64,
    members: Vec<(usize, ObjectId, Location)>,
}

impl ReusePack {
    /// Borrow only members whose freshly read table still agrees with the
    /// indexed location. Validate the complete framing first, without allocating
    /// another decoded table or trusting the cache's offsets as authority.
    pub(super) fn members<'a>(
        &'a self,
        bytes: &'a [u8],
    ) -> Option<impl Iterator<Item = (usize, ObjectId, &'a [u8])> + 'a> {
        if bytes.len() as u64 != self.len {
            return None;
        }
        let count = header_count(bytes.get(..HEADER_BYTES)?, self.len).ok()? as usize;
        let table_end = HEADER_BYTES + count * ENTRY_BYTES;
        let table = bytes.get(HEADER_BYTES..table_end)?;
        visit_table(table, self.len, |_, _, _| {}).ok()?;
        Some(self.members.iter().filter_map(move |&(at, id, location)| {
            let start = location.entry as usize * ENTRY_BYTES;
            let row = table.get(start..start + ENTRY_BYTES)?;
            if row[..32] != id.0
                || row[32..40] != location.offset.to_le_bytes()
                || row[40..44] != location.len.to_le_bytes()
            {
                return None;
            }
            let start = usize::try_from(location.offset).ok()?;
            let end = start.checked_add(location.len as usize)?;
            bytes.get(start..end).map(|bytes| (at, id, bytes))
        }))
    }
}

/// Encode `objects` as one pack. The caller never repeats an identity.
pub(super) fn encode(objects: &[(ObjectId, &[u8])]) -> Vec<u8> {
    let table_end = HEADER_BYTES + objects.len() * ENTRY_BYTES;
    let payload: usize = objects.iter().map(|(_, bytes)| bytes.len()).sum();
    let mut out = Vec::with_capacity(table_end + payload);
    encode_into(objects, |bytes| out.extend_from_slice(bytes));
    out
}

fn encode_into(objects: &[(ObjectId, &[u8])], mut write: impl FnMut(&[u8])) {
    write(&PACK_MAGIC);
    write(&PACK_VERSION.to_le_bytes());
    write(&0u16.to_le_bytes());
    write(
        &u32::try_from(objects.len())
            .expect("a batch flushes far below u32::MAX objects")
            .to_le_bytes(),
    );
    let mut offset = (HEADER_BYTES + objects.len() * ENTRY_BYTES) as u64;
    for (id, bytes) in objects {
        write(&id.0);
        write(&offset.to_le_bytes());
        let len = u32::try_from(bytes.len()).expect("a stored object is far below 4 GiB");
        write(&len.to_le_bytes());
        offset += u64::from(len);
    }
    for (_, bytes) in objects {
        write(bytes);
    }
}

/// The canonical file name of a pack's complete bytes.
pub(super) fn name(bytes: &[u8]) -> String {
    format!("{}.pack", fgdb_crypto::blake3::hash(bytes).to_hex())
}

/// Extract the 32-byte `ObjectId` stem from a canonical `<64-hex>.pack` path.
pub(super) fn pack_id_from_path(path: &Path) -> Option<ObjectId> {
    let stem = path.file_stem()?.to_str()?;
    if stem.len() != 64 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut id = [0u8; 32];
    for (dst, pair) in id.iter_mut().zip(stem.as_bytes().as_chunks::<2>().0) {
        let digit = |c: u8| {
            if c.is_ascii_digit() {
                c - b'0'
            } else {
                c.to_ascii_lowercase() - b'a' + 10
            }
        };
        *dst = (digit(pair[0]) << 4) | digit(pair[1]);
    }
    Some(ObjectId(id))
}

/// The incumbent complete-pack name without allocating a second payload copy.
/// Publication checks that path before deduplication so a damaged existing
/// realization cannot be bypassed by changing the offered group's layout.
pub(super) fn name_of(objects: &[(ObjectId, &[u8])]) -> String {
    let mut hash = fgdb_crypto::blake3::Hasher::new();
    encode_into(objects, |bytes| {
        hash.update(bytes);
    });
    format!("{}.pack", hash.finalize().to_hex())
}

/// The declared object count, after checking the fixed header.
fn header_count(header: &[u8], file_len: u64) -> Result<u64, &'static str> {
    let header: &[u8; HEADER_BYTES] = header.try_into().map_err(|_| "short pack header")?;
    if header[..4] != PACK_MAGIC {
        return Err("not a pack");
    }
    if u16::from_le_bytes([header[4], header[5]]) != PACK_VERSION
        || u16::from_le_bytes([header[6], header[7]]) != 0
    {
        return Err("unknown pack version");
    }
    let count = u64::from(u32::from_le_bytes([
        header[8], header[9], header[10], header[11],
    ]));
    if count > MAX_PACK_OBJECTS
        || HEADER_BYTES as u64 + count * ENTRY_BYTES as u64 > file_len
        || file_len > MAX_PACK_BYTES
    {
        return Err("pack table exceeds its file");
    }
    Ok(count)
}

/// Decode and admit a pack table, `table` being the bytes right after the
/// header. Refuses every shape but the canonical one [`encode`] writes.
fn decode_table(table: &[u8], file_len: u64) -> Result<PackEntries, &'static str> {
    let mut entries = Vec::with_capacity(table.len() / ENTRY_BYTES);
    visit_table(table, file_len, |id, offset, len| {
        entries.push((id, offset, len));
    })?;
    Ok(entries)
}

/// Extract all admitted member object identities from a complete logical pack image.
pub(super) fn member_ids(bytes: &[u8]) -> Option<Vec<ObjectId>> {
    if bytes.len() < HEADER_BYTES {
        return None;
    }
    let len = bytes.len() as u64;
    let count = header_count(&bytes[..HEADER_BYTES], len).ok()? as usize;
    let table_end = HEADER_BYTES.checked_add(count.checked_mul(ENTRY_BYTES)?)?;
    if table_end > bytes.len() {
        return None;
    }
    let mut ids = Vec::with_capacity(count);
    visit_table(&bytes[HEADER_BYTES..table_end], len, |id, _, _| {
        ids.push(id);
    })
    .ok()?;
    Some(ids)
}

fn visit_table(
    table: &[u8],
    file_len: u64,
    mut visit: impl FnMut(ObjectId, u64, u32),
) -> Result<(), &'static str> {
    let (rows, torn) = table.as_chunks::<ENTRY_BYTES>();
    if !torn.is_empty() {
        return Err("torn pack table");
    }
    let mut next = (HEADER_BYTES + table.len()) as u64;
    for entry in rows {
        let id = ObjectId(entry[..32].try_into().expect("32-byte identity"));
        let offset = u64::from_le_bytes(entry[32..40].try_into().expect("8-byte offset"));
        let len = u32::from_le_bytes(entry[40..44].try_into().expect("4-byte length"));
        if offset != next {
            return Err("pack objects are not back to back");
        }
        next = offset
            .checked_add(u64::from(len))
            .ok_or("pack object overflows")?;
        if next > file_len {
            return Err("pack object runs past its file");
        }
        visit(id, offset, len);
    }
    if next != file_len {
        return Err("pack has bytes no table entry names");
    }
    Ok(())
}

enum Slot {
    Empty,
    Loading,
    Loaded(Arc<[u8]>),
    /// Loaded, then released: evicted once spent, or left by a walk that
    /// ended. Later reads take one object at a time until the next walk.
    Drained,
}

struct PackFile {
    path: PathBuf,
    len: u64,
    objects: u64,
    /// Distinct wanted objects this pack has served by any path: whole, or
    /// one at a time while another read was loading it. At `named` the pack
    /// is spent, and only then may it be evicted.
    served: std::sync::atomic::AtomicU64,
    /// One bit per table entry the current root walk will read; outside a
    /// walk, every entry. A compaction leaves objects its root no longer
    /// names in old packs: counted, they kept those packs unspent through
    /// the compaction's reopen, which filled the budget and sent 199,014 of
    /// a web-google reopen's reads one at a time.
    wanted: Box<[std::sync::atomic::AtomicU64]>,
    /// Entries set in `wanted`.
    named: std::sync::atomic::AtomicU64,
    /// One bit per table entry, set once that object has been served. Many
    /// blocks can name one small object (an identical property patch), and
    /// counting each of those reads would spend the pack before the walk
    /// reached its other objects: a packed road-ny open read 5,375 objects
    /// 39,396 extra times. Those rereads continue after the last distinct
    /// object, so a spent pack stays resident until its bytes are needed:
    /// releasing it at once sent 36,576 of one open's reads one at a time.
    seen: Box<[std::sync::atomic::AtomicU64]>,
    slot: Mutex<Slot>,
}

/// Own the residency reservation across every suspension of a whole-pack
/// read. Cancellation drops the future without visiting its error arm, so
/// cleanup must be tied to the reservation's lifetime instead.
struct LoadingPack<'a> {
    pack: &'a PackFile,
    resident: &'a Mutex<usize>,
    size: usize,
    active: bool,
}

impl LoadingPack<'_> {
    fn publish(mut self, bytes: Arc<[u8]>) {
        *self.pack.slot.lock().expect("pack slot") = Slot::Loaded(bytes);
        // The loaded slot now owns these resident bytes. No await separates
        // publication from disarming the refund.
        self.active = false;
    }
}

impl Drop for LoadingPack<'_> {
    fn drop(&mut self) {
        if self.active {
            // Match admission's slot -> resident lock order. release/rearm
            // leave Loading alone; only this guard owns its reservation.
            let mut slot = self.pack.slot.lock().expect("pack slot");
            let mut resident = self.resident.lock().expect("resident packs");
            *resident -= self.size;
            *slot = Slot::Empty;
        }
    }
}

impl PackFile {
    /// Forget which objects have been served.
    fn forget(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        for word in &self.seen {
            word.store(0, Relaxed);
        }
        self.served.store(0, Relaxed);
    }

    /// Want every object in the table.
    fn want_everything(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let objects = usize::try_from(self.objects).expect("a pack table fits memory");
        for (at, word) in self.wanted.iter().enumerate() {
            let bits = (objects - 64 * at).min(64);
            word.store(
                if bits == 64 {
                    u64::MAX
                } else {
                    (1 << bits) - 1
                },
                Relaxed,
            );
        }
        self.named.store(self.objects, Relaxed);
    }
}

#[derive(Default)]
struct Table {
    packs: Vec<Arc<PackFile>>,
    /// Every pack file name this index has examined, admitted or not, so a
    /// refresh reads each table once.
    seen: HashSet<OsString>,
    objects: HashMap<ObjectId, Location>,
    /// Older copies of an object some newer pack also holds.
    older: HashMap<ObjectId, Vec<Location>>,
    buffered: Option<Arc<BufferedLocations>>,
    // All index allocations above drop before their discovery reservations.
    // Per-file allowance also covers this vector's geometric growth.
    discovery_charges: Vec<MemoryCharge>,
}

impl Table {
    fn retain_discovery(&mut self, charge: Option<MemoryCharge>) {
        if let Some(charge) = charge {
            self.discovery_charges.push(charge);
        }
    }

    fn preferred(&self, id: ObjectId) -> Option<Location> {
        if let Some(index) = &self.buffered {
            let entry = index.entries.get(index.first(id))?;
            return (entry.0 == id).then_some(entry.1);
        }
        self.objects.get(&id).copied()
    }
}

/// The packs of one block directory and where each packed object is.
/// Shared by every clone of a store; packs are immutable once named.
pub(super) struct PackIndex {
    dir: PathBuf,
    table: RwLock<Table>,
    ecs: Option<(
        super::ecs_extent::StrataEcsConfig,
        fgdb_types::ids::DatabaseSecurityNamespaceId,
    )>,
    /// A verification reader must observe its filesystem on every object read,
    /// never a complete pack retained by an earlier read or scrub sweep.
    cache_reads: bool,
    /// Bytes of whole packs admitted as resident, never more than
    /// [`PACK_CACHE_BYTES`]. A pack being loaded is counted from the start.
    resident: Mutex<usize>,
    /// Whole-pack reads so far.
    #[cfg(test)]
    whole_reads: std::sync::atomic::AtomicUsize,
    discovery_pool: Option<MemoryPool>,
    // The directory path and empty-index bookkeeping outlive no charge.
    _directory_charge: Option<MemoryCharge>,
}

impl PackIndex {
    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    #[allow(dead_code)]
    pub(super) fn pack_paths(&self) -> Vec<(PathBuf, ObjectId)> {
        let table = self.table.read().expect("pack table");
        table
            .packs
            .iter()
            .filter_map(|p| pack_id_from_path(&p.path).map(|id| (p.path.clone(), id)))
            .collect()
    }

    pub(super) async fn load_with_ecs<V: Vfs>(
        cx: &impl StorageReadCx,
        vfs: &V,
        dir: PathBuf,
        ecs: Option<(
            super::ecs_extent::StrataEcsConfig,
            fgdb_types::ids::DatabaseSecurityNamespaceId,
        )>,
    ) -> Result<Self, StoreError> {
        let index = Self {
            dir,
            table: RwLock::new(Table::default()),
            ecs,
            cache_reads: true,
            resident: Mutex::new(0),
            #[cfg(test)]
            whole_reads: std::sync::atomic::AtomicUsize::new(0),
            discovery_pool: None,
            _directory_charge: None,
        };
        index.refresh(cx, vfs).await?;
        Ok(index)
    }

    /// Discover physical pack locations under the buffered reader's pool.
    /// Header/table decoding and retained directory/index metadata share the
    /// same owner; no whole-pack payload cache is available on this index.
    pub(super) async fn load_buffered_with_ecs<V: Vfs>(
        cx: &impl StorageReadCx,
        vfs: &V,
        dir: PathBuf,
        ecs: Option<(
            super::ecs_extent::StrataEcsConfig,
            fgdb_types::ids::DatabaseSecurityNamespaceId,
        )>,
        pool: MemoryPool,
    ) -> Result<Self, StoreError> {
        let directory_charge = pool
            .reserve(cx, discovery_path_bytes(&dir)?)
            .map_err(discovery_memory)?;
        let index = Self {
            dir,
            table: RwLock::new(Table::default()),
            ecs,
            cache_reads: false,
            resident: Mutex::new(0),
            #[cfg(test)]
            whole_reads: std::sync::atomic::AtomicUsize::new(0),
            discovery_pool: Some(pool),
            _directory_charge: Some(directory_charge),
        };
        index.refresh(cx, vfs).await?;
        Ok(index)
    }

    fn reserve_discovery(
        &self,
        cx: &impl StorageReadCx,
        bytes: usize,
    ) -> Result<Option<MemoryCharge>, StoreError> {
        self.discovery_pool
            .as_ref()
            .map(|pool| pool.reserve(cx, bytes))
            .transpose()
            .map_err(discovery_memory)
    }

    fn reserve_table(
        &self,
        cx: &impl StorageReadCx,
        count: u64,
    ) -> Result<(Option<MemoryCharge>, Option<MemoryCharge>), StoreError> {
        let count =
            usize::try_from(count).map_err(|_| discovery_memory(MemoryError::SizeOverflow))?;
        // The immutable location array is admitted separately when this
        // table is accepted. Keep only the two exact membership bitmaps here.
        let retained = count
            .div_ceil(64)
            .checked_mul(2 * size_of::<std::sync::atomic::AtomicU64>())
            .ok_or_else(|| discovery_memory(MemoryError::SizeOverflow))?;
        let temporary = count
            .checked_mul(DISCOVERY_DECODE_ENTRY_BYTES)
            .ok_or_else(|| discovery_memory(MemoryError::SizeOverflow))?;
        let retained = self.reserve_discovery(cx, retained)?;
        let temporary = self.reserve_discovery(cx, temporary)?;
        Ok((retained, temporary))
    }

    /// Re-admit the current on-disk tables without sharing location metadata
    /// or payload residency with an ordinary store. Invalid tables leave their
    /// objects absent; they cannot be rescued by an earlier admitted offset.
    #[allow(dead_code)]
    pub(super) async fn load_for_verification<V: Vfs>(
        cx: &impl StorageReadCx,
        vfs: &V,
        dir: PathBuf,
    ) -> Result<Self, StoreError> {
        Self::load_for_verification_with_ecs(cx, vfs, dir, None).await
    }

    pub(super) async fn load_for_verification_with_ecs<V: Vfs>(
        cx: &impl StorageReadCx,
        vfs: &V,
        dir: PathBuf,
        ecs: Option<(
            super::ecs_extent::StrataEcsConfig,
            fgdb_types::ids::DatabaseSecurityNamespaceId,
        )>,
    ) -> Result<Self, StoreError> {
        let mut index = Self::load_with_ecs(cx, vfs, dir, ecs).await?;
        index.cache_reads = false;
        Ok(index)
    }

    /// Read the tables of packs this index has not examined yet: another
    /// process may have published since this store was opened. Returns
    /// whether any object location was added. A pack whose table is not
    /// admitted is skipped; the objects only it holds read as absent.
    pub(super) async fn refresh<V: Vfs>(
        &self,
        cx: &impl StorageReadCx,
        vfs: &V,
    ) -> Result<bool, StoreError> {
        let mut entries = match cx.with_restriction_async(vfs.read_dir(&self.dir)).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let mut added = false;
        while let Some(entry) = cx.with_restriction_async(entries.next_entry()).await? {
            let file_name = entry.file_name();
            if !Path::new(&file_name)
                .extension()
                .is_some_and(|extension| extension == "pack")
                || self
                    .table
                    .read()
                    .expect("pack table")
                    .seen
                    .contains(&file_name)
            {
                continue;
            }
            let path = entry.path();
            let name_charge = self.reserve_discovery(cx, discovery_path_bytes(&path)?)?;
            let admitted = self.read_table(cx, vfs, &path).await?;
            let mut table = self.table.write().expect("pack table");
            if table.seen.contains(&file_name) {
                // A competing discovery owns the retained copy. The losing
                // reader drops its decoded table and refunds only its charges.
                continue;
            }
            if let Some(AdmittedTable {
                len,
                objects,
                retained,
                _workspace,
            }) = admitted
            {
                added |= !objects.is_empty();
                self.register(cx, &mut table, path, len, objects)?;
                table.retain_discovery(retained);
            }
            table.retain_discovery(name_charge);
            table.seen.insert(file_name);
        }
        Ok(added)
    }

    /// The admitted table of one pack file, or `None` when it is not one.
    async fn read_table<V: Vfs>(
        &self,
        cx: &impl StorageReadCx,
        vfs: &V,
        path: &Path,
    ) -> Result<Option<AdmittedTable>, StoreError> {
        if let Some((cfg, ns)) = &self.ecs {
            let Some(pack_id) = pack_id_from_path(path) else {
                return Ok(None);
            };
            let file1 = cx.with_restriction_async(vfs.open_read(path)).await?;
            let header = match self.discovery_pool.as_ref() {
                Some(pool) => {
                    super::ecs_extent::read_admitted_range_with_len(
                        cx,
                        file1,
                        cfg,
                        *ns,
                        super::ecs_extent::ExtentObjectKind::Pack,
                        pack_id,
                        0,
                        HEADER_BYTES,
                        pool,
                    )
                    .await
                }
                None => {
                    super::ecs_extent::read_extent_range_with_len_from_file(
                        cx,
                        file1,
                        cfg,
                        *ns,
                        super::ecs_extent::ExtentObjectKind::Pack,
                        pack_id,
                        0,
                        HEADER_BYTES,
                    )
                    .await
                }
            };
            let (logical_len, header) = match header {
                Ok(pair) => pair,
                Err(Ok(
                    error @ (super::ExtentError::AuthenticationFailed
                    | super::ExtentError::Memory(_)),
                )) => return Err(StoreError::Extent(error)),
                Err(Ok(_)) => return Ok(None),
                Err(Err(io)) => return Err(StoreError::Io(io)),
            };
            let Ok(count) = header_count(&header, logical_len) else {
                return Ok(None);
            };
            let (retained, workspace) = self.reserve_table(cx, count)?;
            let table_bytes = usize::try_from(count).expect("bounded count") * ENTRY_BYTES;
            let file2 = cx.with_restriction_async(vfs.open_read(path)).await?;
            let table = match self.discovery_pool.as_ref() {
                Some(pool) => {
                    super::ecs_extent::read_admitted_range(
                        cx,
                        file2,
                        cfg,
                        *ns,
                        super::ecs_extent::ExtentObjectKind::Pack,
                        pack_id,
                        HEADER_BYTES as u64,
                        table_bytes,
                        pool,
                    )
                    .await
                }
                None => {
                    super::ecs_extent::read_extent_range_from_file(
                        cx,
                        file2,
                        cfg,
                        *ns,
                        super::ecs_extent::ExtentObjectKind::Pack,
                        pack_id,
                        HEADER_BYTES as u64,
                        table_bytes,
                    )
                    .await
                }
            };
            let table = match table {
                Ok(table) => table,
                Err(Ok(
                    error @ (super::ExtentError::AuthenticationFailed
                    | super::ExtentError::Memory(_)),
                )) => return Err(StoreError::Extent(error)),
                Err(Ok(_)) => return Ok(None),
                Err(Err(io)) => return Err(StoreError::Io(io)),
            };
            let objects = decode_table(&table, logical_len).ok();
            drop(table);
            return Ok(objects.map(|objects| AdmittedTable {
                len: logical_len,
                objects,
                retained,
                _workspace: workspace,
            }));
        }
        cx.with_restriction_async(async {
            let mut file = vfs.open_read(path).await?;
            let len = file.metadata().await?.len();
            let mut header = [0u8; HEADER_BYTES];
            if len < HEADER_BYTES as u64 {
                return Ok(None);
            }
            file.read_exact(&mut header).await?;
            if super::ecs_extent::is_encoded_extent(&header) {
                return Err(StoreError::Extent(
                    super::ecs_extent::ExtentError::AuthenticationFailed,
                ));
            }
            let Ok(count) = header_count(&header, len) else {
                return Ok(None);
            };
            let (retained, workspace) = self.reserve_table(cx, count)?;
            let mut table = vec![0u8; usize::try_from(count).expect("bounded count") * ENTRY_BYTES];
            file.read_exact(&mut table).await?;
            let objects = decode_table(&table, len).ok();
            drop(table);
            Ok(objects.map(|objects| AdmittedTable {
                len,
                objects,
                retained,
                _workspace: workspace,
            }))
        })
        .await
    }

    fn locations(
        pack: u32,
        objects: &PackEntries,
    ) -> impl Iterator<Item = (ObjectId, Location)> + '_ {
        objects
            .iter()
            .enumerate()
            .map(move |(entry, &(id, offset, len))| {
                let entry =
                    u32::try_from(entry).expect("a pack table is far below u32::MAX entries");
                (
                    id,
                    Location {
                        pack,
                        entry,
                        offset,
                        len,
                    },
                )
            })
    }

    fn register(
        &self,
        cx: &impl StorageReadCx,
        table: &mut Table,
        path: PathBuf,
        len: u64,
        objects: PackEntries,
    ) -> Result<(), StoreError> {
        if let Some(pool) = &self.discovery_pool {
            let pack = u32::try_from(table.packs.len()).expect("fewer than u32::MAX packs");
            let previous = table
                .buffered
                .as_ref()
                .map_or(&[][..], |index| &index.entries);
            let count = previous
                .len()
                .checked_add(objects.len())
                .ok_or_else(|| discovery_memory(MemoryError::SizeOverflow))?;
            let bytes = count
                .checked_mul(size_of::<(ObjectId, Location)>())
                .and_then(|entries| {
                    entries.checked_add(size_of::<BufferedLocations>() + DISCOVERY_INDEX_OVERHEAD)
                })
                .ok_or_else(|| discovery_memory(MemoryError::SizeOverflow))?;
            // Keep the previous array admitted until its final user releases
            // it. Each occurrence remains available, newest position first.
            let charge = pool.reserve(cx, bytes).map_err(discovery_memory)?;
            let mut entries = Vec::new();
            entries.try_reserve_exact(count).map_err(|_| {
                discovery_memory(MemoryError::AllocationFailed { requested: bytes })
            })?;
            if entries.capacity() > count {
                return Err(discovery_memory(MemoryError::SizeOverflow));
            }
            entries.extend_from_slice(previous);
            entries.extend(Self::locations(pack, &objects));
            entries.sort_unstable_by_key(|(id, location)| {
                (
                    id.0,
                    std::cmp::Reverse(location.pack),
                    std::cmp::Reverse(location.entry),
                )
            });
            table.buffered = Some(Arc::new(BufferedLocations {
                entries,
                _charge: charge,
            }));
        }
        Self::insert(table, path, len, objects);
        Ok(())
    }

    fn insert(table: &mut Table, path: PathBuf, len: u64, objects: PackEntries) {
        let pack = u32::try_from(table.packs.len()).expect("fewer than u32::MAX packs");
        let words = objects.len().div_ceil(64);
        let pack_file = PackFile {
            path,
            len,
            objects: objects.len() as u64,
            served: std::sync::atomic::AtomicU64::new(0),
            wanted: (0..words)
                .map(|_| std::sync::atomic::AtomicU64::new(0))
                .collect(),
            named: std::sync::atomic::AtomicU64::new(0),
            seen: (0..words)
                .map(|_| std::sync::atomic::AtomicU64::new(0))
                .collect(),
            slot: Mutex::new(Slot::Empty),
        };
        pack_file.want_everything();
        table.packs.push(Arc::new(pack_file));
        if table.buffered.is_none() {
            for (id, location) in Self::locations(pack, &objects) {
                if let Some(previous) = table.objects.insert(id, location) {
                    table.older.entry(id).or_default().insert(0, previous);
                }
            }
        }
    }

    /// Register a pack this process just published under `path`.
    pub(super) fn published(
        &self,
        cx: &impl StorageReadCx,
        path: PathBuf,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        let file_name = path
            .file_name()
            .expect("a pack path names a file")
            .to_os_string();
        if self
            .table
            .read()
            .expect("pack table")
            .seen
            .contains(&file_name)
        {
            return Ok(());
        }
        let name_charge = self.reserve_discovery(cx, discovery_path_bytes(&path)?)?;
        let len = bytes.len() as u64;
        let count = header_count(&bytes[..HEADER_BYTES], len).expect("a pack this store encoded");
        let (retained, _workspace) = self.reserve_table(cx, count)?;
        let objects = decode_table(
            &bytes[HEADER_BYTES..HEADER_BYTES + count as usize * ENTRY_BYTES],
            len,
        )
        .expect("a pack this store encoded");
        let mut table = self.table.write().expect("pack table");
        if !table.seen.contains(&file_name) {
            self.register(cx, &mut table, path, len, objects)?;
            table.retain_discovery(name_charge);
            table.retain_discovery(retained);
            table.seen.insert(file_name);
        }
        Ok(())
    }

    /// Every packed copy of `id`, newest first.
    pub(super) fn locate(&self, id: ObjectId) -> Located {
        let table = self.table.read().expect("pack table");
        if let Some(index) = &table.buffered {
            let start = index.first(id);
            let Some(entry) = index.entries.get(start).filter(|entry| entry.0 == id) else {
                return Located::None;
            };
            let entries = &index.entries[start..];
            if entries.get(1).is_none_or(|entry| entry.0 != id) {
                return Located::One(entry.1);
            }
            let end = start + entries.partition_point(|entry| entry.0 == id);
            return Located::Buffered {
                index: Arc::clone(index),
                range: start..end,
            };
        }
        let Some(&newest) = table.objects.get(&id) else {
            return Located::None;
        };
        match table.older.get(&id) {
            None => Located::One(newest),
            Some(older) => {
                let mut all = Vec::with_capacity(1 + older.len());
                all.push(newest);
                all.extend_from_slice(older);
                Located::Several(all)
            }
        }
    }

    /// Group the currently preferred location of every offered identity. A
    /// miss is still an ordinary new publication, so fresh commits add no
    /// filesystem scan to discover candidates. Reads/publications refresh the
    /// shared index through their existing paths.
    pub(super) fn reuse_candidates(
        &self,
        objects: impl IntoIterator<Item = ObjectId>,
    ) -> Vec<ReusePack> {
        let table = self.table.read().expect("pack table");
        let mut groups = BTreeMap::<u32, ReusePack>::new();
        for (at, id) in objects.into_iter().enumerate() {
            let Some(location) = table.preferred(id) else {
                continue;
            };
            groups
                .entry(location.pack)
                .or_insert_with(|| {
                    let pack = &table.packs[location.pack as usize];
                    ReusePack {
                        path: pack.path.clone(),
                        len: pack.len,
                        members: Vec::new(),
                    }
                })
                .members
                .push((at, id, location));
        }
        groups.into_values().collect()
    }

    /// The bytes at `location`, refusing an object over `limit` before any
    /// read. The caller verifies the object's identity, as for a loose read.
    /// This per-read arm neither populates nor borrows whole-pack payloads.
    pub(super) async fn read_uncached<V: Vfs>(
        &self,
        cx: &impl StorageReadCx,
        vfs: &V,
        location: Location,
        limit: u64,
        pool: Option<&crate::tiered::memory::MemoryPool>,
    ) -> Result<Vec<u8>, StoreError> {
        super::ensure_size_within_limit(location.len(), limit)?;
        let pack =
            Arc::clone(&self.table.read().expect("pack table").packs[location.pack as usize]);
        self.read_direct(cx, vfs, &pack, location, pool).await
    }

    /// The ordinary cached object reader. Callers still prove object identity;
    /// admission of a pack location never substitutes for that proof.
    pub(super) async fn read<V: Vfs>(
        &self,
        cx: &impl StorageReadCx,
        vfs: &V,
        location: Location,
        limit: u64,
    ) -> Result<Vec<u8>, StoreError> {
        super::ensure_size_within_limit(location.len(), limit)?;
        let pack =
            Arc::clone(&self.table.read().expect("pack table").packs[location.pack as usize]);
        if !self.cache_reads {
            return self.read_direct(cx, vfs, &pack, location, None).await;
        }
        let start = usize::try_from(location.offset).expect("pack offsets fit memory");
        let end = start + location.len as usize;
        let size = usize::try_from(pack.len).unwrap_or(usize::MAX);
        let loading = {
            let mut slot = pack.slot.lock().expect("pack slot");
            match &*slot {
                Slot::Loaded(bytes) => {
                    let object = bytes[start..end].to_vec();
                    drop(slot);
                    self.served(&pack, location.entry);
                    return Ok(object);
                }
                Slot::Loading | Slot::Drained => false,
                Slot::Empty => {
                    let mut resident = self.resident.lock().expect("resident packs");
                    let admitted = fits(*resident, size) || self.evict_spent(&mut resident, size);
                    if admitted {
                        *resident += size;
                        *slot = Slot::Loading;
                    }
                    admitted
                }
            }
        };
        if !loading {
            // Another read is loading this pack, a walk already drained it,
            // or the resident budget is spent: read just this object.
            let object = self.read_direct(cx, vfs, &pack, location, None).await?;
            self.served(&pack, location.entry);
            return Ok(object);
        }
        // No suspension occurs between reserving the bytes and installing
        // their owner. Dropping either the read or its caller refunds them.
        let loading = LoadingPack {
            pack: &pack,
            resident: &self.resident,
            size,
            active: true,
        };
        let bytes = self.read_whole(cx, vfs, &pack).await?;
        let object = bytes[start..end].to_vec();
        loading.publish(bytes);
        self.served(&pack, location.entry);
        Ok(object)
    }

    async fn read_direct<V: Vfs>(
        &self,
        cx: &impl StorageReadCx,
        vfs: &V,
        pack: &PackFile,
        location: Location,
        pool: Option<&crate::tiered::memory::MemoryPool>,
    ) -> Result<Vec<u8>, StoreError> {
        let pool = pool.or(self.discovery_pool.as_ref());
        if let Some((cfg, ns)) = &self.ecs {
            let pack_id = pack_id_from_path(&pack.path).ok_or_else(|| {
                StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "pack path does not carry a canonical 64-hex identity",
                ))
            })?;
            let file = cx.with_restriction_async(vfs.open_read(&pack.path)).await?;
            if let Some(pool) = pool {
                return super::ecs_extent::read_admitted_range(
                    cx,
                    file,
                    cfg,
                    *ns,
                    super::ecs_extent::ExtentObjectKind::Pack,
                    pack_id,
                    location.offset,
                    location.len as usize,
                    pool,
                )
                .await
                .map_err(|err| match err {
                    Ok(ext_err) => StoreError::Extent(ext_err),
                    Err(io_err) => StoreError::Io(io_err),
                });
            }
            return super::ecs_extent::read_extent_range_from_file(
                cx,
                file,
                cfg,
                *ns,
                super::ecs_extent::ExtentObjectKind::Pack,
                pack_id,
                location.offset,
                location.len as usize,
            )
            .await
            .map_err(|err| match err {
                Ok(ext_err) => StoreError::Extent(ext_err),
                Err(io_err) => StoreError::Io(io_err),
            });
        }
        cx.with_restriction_async(async {
            let mut file = vfs.open_read(&pack.path).await?;
            file.seek(SeekFrom::Start(location.offset)).await?;
            let mut bytes = vec![0u8; location.len as usize];
            file.read_exact(&mut bytes).await?;
            Ok::<_, std::io::Error>(bytes)
        })
        .await
        .map_err(StoreError::Io)
    }

    /// Count the object at `entry` served, once however often it is read,
    /// when it is one the pack is wanted for.
    fn served(&self, pack: &PackFile, entry: u32) {
        use std::sync::atomic::Ordering::Relaxed;
        let (word, bit) = (entry as usize / 64, 1u64 << (entry % 64));
        if pack.seen[word].fetch_or(bit, Relaxed) & bit == 0
            && pack.wanted[word].load(Relaxed) & bit != 0
        {
            pack.served.fetch_add(1, Relaxed);
        }
    }

    /// Release spent resident packs until `size` more bytes fit the budget,
    /// reporting whether they now do. The caller holds the slot of the pack
    /// it is admitting and `resident`, so this never waits: a pack whose slot
    /// another read holds is skipped, as is the whole pass while the table is
    /// being extended.
    fn evict_spent(&self, resident: &mut usize, size: usize) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let Ok(table) = self.table.try_read() else {
            return false;
        };
        for pack in &table.packs {
            if fits(*resident, size) {
                break;
            }
            if pack.served.load(Relaxed) < pack.named.load(Relaxed) {
                continue;
            }
            let Ok(mut slot) = pack.slot.try_lock() else {
                continue;
            };
            if matches!(*slot, Slot::Loaded(_)) {
                *slot = Slot::Drained;
                *resident -= usize::try_from(pack.len).unwrap_or(usize::MAX);
            }
        }
        fits(*resident, size)
    }

    /// A root walk is about to read every object its root names: each pack an
    /// earlier walk drained may be loaded whole again. Without this a second
    /// walk in one process read every object it shared with the first one at
    /// a time, an open, a seek and a read each: compacting a packed road-ny
    /// spent 1,374 of its 2,531 main-thread samples re-reading the blocks the
    /// open had just read.
    ///
    /// `named` is every object the walk will read by identity; a pack is
    /// spent once it has served those it holds, whatever else it holds.
    pub(super) fn rearm(&self, named: impl IntoIterator<Item = ObjectId>) {
        use std::sync::atomic::Ordering::Relaxed;
        for pack in self.packs() {
            let mut slot = pack.slot.lock().expect("pack slot");
            if matches!(*slot, Slot::Drained) {
                *slot = Slot::Empty;
            }
            drop(slot);
            pack.forget();
            for word in &pack.wanted {
                word.store(0, Relaxed);
            }
            pack.named.store(0, Relaxed);
        }
        let table = self.table.read().expect("pack table");
        for id in named {
            let Some(location) = table.preferred(id) else {
                continue;
            };
            let pack = &table.packs[location.pack as usize];
            let bit = 1u64 << (location.entry % 64);
            if pack.wanted[location.entry as usize / 64].fetch_or(bit, Relaxed) & bit == 0 {
                pack.named.fetch_add(1, Relaxed);
            }
        }
    }

    /// A root walk is done: release every pack it left resident, spent or not.
    /// A pack holding objects the walked root no longer names (a compaction
    /// superseded them) is never spent, so without this it would keep its
    /// share of the budget for the life of the store.
    /// Every pack is then wanted for all of its objects again, as before
    /// any walk.
    pub(super) fn release(&self) {
        let mut freed = 0;
        for pack in self.packs() {
            let mut slot = pack.slot.lock().expect("pack slot");
            if matches!(*slot, Slot::Loaded(_)) {
                *slot = Slot::Drained;
                freed += usize::try_from(pack.len).unwrap_or(usize::MAX);
            }
            drop(slot);
            pack.forget();
            pack.want_everything();
        }
        *self.resident.lock().expect("resident packs") -= freed;
    }

    /// The packs indexed so far. A caller locks their slots only after the
    /// table lock is released: a read holding a slot may need the table.
    fn packs(&self) -> Vec<Arc<PackFile>> {
        self.table.read().expect("pack table").packs.clone()
    }

    /// How many times a pack has been read whole.
    #[cfg(test)]
    pub(super) fn whole_reads(&self) -> usize {
        self.whole_reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Spend the whole resident budget, so every later read of a pack not
    /// yet resident takes the one-object path.
    #[cfg(test)]
    pub(super) fn spend_resident_budget(&self) {
        *self.resident.lock().expect("resident packs") = PACK_CACHE_BYTES;
    }

    /// How many packs are loaded whole.
    #[cfg(test)]
    pub(super) fn resident_packs(&self) -> usize {
        self.packs()
            .iter()
            .filter(|pack| matches!(*pack.slot.lock().expect("pack slot"), Slot::Loaded(_)))
            .count()
    }

    async fn read_whole<V: Vfs>(
        &self,
        cx: &impl StorageReadCx,
        vfs: &V,
        pack: &PackFile,
    ) -> Result<Arc<[u8]>, StoreError> {
        #[cfg(test)]
        self.whole_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let file = cx.with_restriction_async(vfs.open_read(&pack.path)).await?;
        let bytes = if let Some((cfg, ns)) = &self.ecs {
            let pack_id = pack_id_from_path(&pack.path).ok_or_else(|| {
                StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "pack path does not carry a canonical 64-hex identity",
                ))
            })?;
            let raw = read_bounded(
                cx,
                file,
                super::ecs_extent::max_encoded_bytes_for_limit(MAX_PACK_BYTES, cfg),
            )
            .await?;
            super::ecs_extent::decode_extent(
                cfg,
                *ns,
                super::ecs_extent::ExtentObjectKind::Pack,
                pack_id,
                MAX_PACK_BYTES,
                &raw,
                false,
            )
            .map_err(StoreError::Extent)?
            .plaintext
        } else {
            read_bounded(cx, file, MAX_PACK_BYTES).await?
        };
        if bytes.len() as u64 != pack.len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "an immutable pack changed length",
            )
            .into());
        }
        Ok(Arc::from(bytes))
    }
}

fn preferred_host_map_path() -> fgdb_unsafe_vfs::MapPath {
    if fgdb_unsafe_vfs::COMPILED_MAP_PATHS.contains(&fgdb_unsafe_vfs::MapPath::Mapped) {
        fgdb_unsafe_vfs::MapPath::Mapped
    } else {
        fgdb_unsafe_vfs::MapPath::Buffered
    }
}

fn vfs_error_to_store_error(error: fgdb_unsafe_vfs::VfsError) -> StoreError {
    match error {
        fgdb_unsafe_vfs::VfsError::Io(io) => StoreError::Io(io),
        fgdb_unsafe_vfs::VfsError::Syscall { errno, .. } => {
            StoreError::Io(std::io::Error::from_raw_os_error(errno))
        }
        fgdb_unsafe_vfs::VfsError::EmptyRange => StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            error.to_string(),
        )),
        fgdb_unsafe_vfs::VfsError::OutOfRange { .. } => StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            error.to_string(),
        )),
    }
}

fn open_host_range_view(
    file: &std::fs::File,
    offset: u64,
    len: usize,
) -> Result<fgdb_unsafe_vfs::FileView, StoreError> {
    let preferred = preferred_host_map_path();
    if let Some(view) = fgdb_unsafe_vfs::open_view(file, offset, len, preferred)
        .map_err(vfs_error_to_store_error)?
    {
        return Ok(view);
    }
    fgdb_unsafe_vfs::open_view(file, offset, len, fgdb_unsafe_vfs::MapPath::Buffered)
        .map_err(vfs_error_to_store_error)?
        .ok_or_else(|| {
            StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "buffered host range view unavailable",
            ))
        })
}

/// Synchronously inspect an uncoded host pack's table via [`fgdb_unsafe_vfs::FileView`],
/// guarded by the caller's [`StorageReadCx`] restriction.
///
/// Selects [`fgdb_unsafe_vfs::MapPath::Mapped`] where compiled and falls back to
/// [`fgdb_unsafe_vfs::MapPath::Buffered`]. The `!Send` [`fgdb_unsafe_vfs::FileView`]
/// stays strictly inside this synchronous scope and never crosses an `.await`.
/// Returns `Ok(None)` when the file is shorter than a pack header or carries a
/// noncanonical header/table shape; encoded ECS extents fail closed with
/// [`StoreError::Extent`].
pub fn inspect_host_pack_table(
    cx: &impl StorageReadCx,
    path: &Path,
) -> Result<Option<PackEntries>, StoreError> {
    cx.with_restriction(|| {
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        if len < HEADER_BYTES as u64 {
            return Ok(None);
        }
        let header_view = open_host_range_view(&file, 0, HEADER_BYTES)?;
        if super::ecs_extent::is_encoded_extent(header_view.bytes()) {
            return Err(StoreError::Extent(
                super::ecs_extent::ExtentError::AuthenticationFailed,
            ));
        }
        let Ok(count) = header_count(header_view.bytes(), len) else {
            return Ok(None);
        };
        drop(header_view);
        let table_bytes = usize::try_from(count)
            .ok()
            .and_then(|entries| entries.checked_mul(ENTRY_BYTES))
            .ok_or_else(|| {
                StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "pack table byte length overflow",
                ))
            })?;
        if table_bytes == 0 {
            return Ok(decode_table(&[], len).ok());
        }
        let table_view = open_host_range_view(&file, HEADER_BYTES as u64, table_bytes)?;
        Ok(decode_table(table_view.bytes(), len).ok())
    })
}

/// Synchronously read one bounded byte slice `[offset, offset + len)` from a host
/// pack file via [`fgdb_unsafe_vfs::FileView`] under the caller's [`StorageReadCx`].
///
/// Out-of-range slices are refused by [`fgdb_unsafe_vfs::plan_range`] before any
/// mapping or read occurs; callers remain responsible for recomputing content
/// identity over the returned bytes (doctrine 5).
pub fn read_host_pack_slice(
    cx: &impl StorageReadCx,
    path: &Path,
    offset: u64,
    len: u32,
    max_bytes: u64,
) -> Result<Vec<u8>, StoreError> {
    let requested = u64::from(len);
    if requested > max_bytes {
        return Err(StoreError::ObjectTooLarge {
            limit: max_bytes,
            observed: requested,
        });
    }
    let slice_len = usize::try_from(len).map_err(|_| {
        StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "pack slice length exceeds platform address size",
        ))
    })?;
    cx.with_restriction(|| {
        let file = std::fs::File::open(path)?;
        let view = open_host_range_view(&file, offset, slice_len)?;
        Ok(view.bytes().to_vec())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> ObjectId {
        ObjectId([byte; 32])
    }

    fn table_of(bytes: &[u8]) -> Result<PackEntries, &'static str> {
        let count = header_count(&bytes[..HEADER_BYTES], bytes.len() as u64)?;
        decode_table(
            &bytes[HEADER_BYTES..HEADER_BYTES + count as usize * ENTRY_BYTES],
            bytes.len() as u64,
        )
    }

    #[test]
    fn a_pack_table_locates_every_object_back_to_back() {
        let objects: Vec<(ObjectId, Vec<u8>)> = vec![
            (id(1), b"first".to_vec()),
            (id(2), Vec::new()),
            (id(3), vec![7u8; 300]),
        ];
        let refs: Vec<(ObjectId, &[u8])> = objects
            .iter()
            .map(|(id, bytes)| (*id, bytes.as_slice()))
            .collect();
        let pack = encode(&refs);
        let table = table_of(&pack).unwrap();
        assert_eq!(table.len(), 3);
        for ((id, offset, len), (expected_id, bytes)) in table.iter().zip(&objects) {
            assert_eq!(id, expected_id);
            let start = *offset as usize;
            assert_eq!(&pack[start..start + *len as usize], bytes.as_slice());
        }
        assert_eq!(name(&pack), name(&pack.clone()));
        assert_eq!(name(&pack), name_of(&refs));
        assert!(name(&pack).ends_with(".pack"));
    }

    #[test]
    fn only_the_canonical_table_shape_is_admitted() {
        let pack = encode(&[(id(1), b"abc"), (id(2), b"defg")]);
        let len = pack.len() as u64;
        let mut wrong_magic = pack.clone();
        wrong_magic[0] = b'X';
        assert_eq!(table_of(&wrong_magic), Err("not a pack"));
        let mut wrong_version = pack.clone();
        wrong_version[4] = 2;
        assert_eq!(table_of(&wrong_version), Err("unknown pack version"));
        let mut too_many = pack.clone();
        too_many[8] = 9;
        assert_eq!(table_of(&too_many), Err("pack table exceeds its file"));
        // The second object no longer starts where the first ends.
        let mut gap = pack.clone();
        let second_offset = HEADER_BYTES + ENTRY_BYTES + 32;
        gap[second_offset] += 1;
        assert_eq!(table_of(&gap), Err("pack objects are not back to back"));
        // A trailing byte no entry names, and a truncated last object.
        let mut trailing = pack.clone();
        trailing.push(0);
        assert_eq!(
            table_of(&trailing),
            Err("pack has bytes no table entry names")
        );
        let truncated = &pack[..pack.len() - 1];
        assert_eq!(table_of(truncated), Err("pack object runs past its file"));
        assert!(table_of(&pack).is_ok_and(|table| table.len() == 2) && len > 0);
    }

    #[test]
    fn a_newer_copy_is_located_first_and_older_ones_are_kept() {
        let mut table = Table::default();
        PackIndex::insert(
            &mut table,
            PathBuf::from("a.pack"),
            100,
            vec![(id(1), 56, 4)],
        );
        PackIndex::insert(
            &mut table,
            PathBuf::from("b.pack"),
            100,
            vec![(id(1), 56, 4), (id(2), 60, 4)],
        );
        let index = PackIndex {
            dir: PathBuf::new(),
            ecs: None,
            cache_reads: true,
            table: RwLock::new(table),
            resident: Mutex::new(0),
            whole_reads: std::sync::atomic::AtomicUsize::new(0),
            discovery_pool: None,
            _directory_charge: None,
        };
        match index.locate(id(1)) {
            Located::Several(all) => {
                assert_eq!(
                    all.iter().map(|location| location.pack).collect::<Vec<_>>(),
                    [1, 0]
                );
            }
            _ => panic!("two copies"),
        }
        assert!(matches!(
            index.locate(id(2)),
            Located::One(Location { pack: 1, .. })
        ));
        assert!(matches!(index.locate(id(3)), Located::None));
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use asupersync::fs::{Metadata, OpenOptions, Permissions, ReadDir, UnixVfs, UnixVfsFile};
    use asupersync::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};
    use asupersync::{Budget, runtime::RuntimeBuilder};
    use fgdb_types::PurposeContexts;
    use std::future::{Future, pending, poll_fn};
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering::SeqCst};
    use std::task::{Context, Poll};

    // Park precisely one selected read. All other operations use the real
    // filesystem, including concurrent fallback and a later whole-pack retry.
    struct HeldVfs {
        phase: AtomicU8,
        entered: Arc<AtomicBool>,
        read_bytes: Arc<AtomicUsize>,
    }
    struct HeldFile {
        inner: UnixVfsFile,
        park: bool,
        park_after_header: bool,
        entered: Arc<AtomicBool>,
        read_bytes: Arc<AtomicUsize>,
    }
    impl AsyncRead for HeldFile {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.park {
                self.entered.store(true, SeqCst);
                Poll::Pending
            } else {
                let before = buf.filled().len();
                let result = Pin::new(&mut self.inner).poll_read(cx, buf);
                let read = buf.filled().len() - before;
                self.read_bytes.fetch_add(read, SeqCst);
                if self.park_after_header && read != 0 {
                    self.park = true;
                }
                result
            }
        }
    }
    impl AsyncWrite for HeldFile {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
    impl AsyncSeek for HeldFile {
        fn poll_seek(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            pos: SeekFrom,
        ) -> Poll<io::Result<u64>> {
            Pin::new(&mut self.inner).poll_seek(cx, pos)
        }
    }
    impl VfsFile for HeldFile {
        async fn metadata(&self) -> io::Result<Metadata> {
            self.inner.metadata().await
        }
        async fn sync_all(&self) -> io::Result<()> {
            self.inner.sync_all().await
        }
        async fn sync_data(&self) -> io::Result<()> {
            self.inner.sync_data().await
        }
        async fn set_len(&self, size: u64) -> io::Result<()> {
            self.inner.set_len(size).await
        }
        async fn set_permissions(&self, perm: Permissions) -> io::Result<()> {
            self.inner.set_permissions(perm).await
        }
    }
    impl Vfs for HeldVfs {
        type File = HeldFile;
        async fn open(&self, path: &Path, opts: &OpenOptions) -> io::Result<Self::File> {
            let phase = self.phase.swap(0, SeqCst);
            if phase == 1 {
                self.entered.store(true, SeqCst);
                pending::<()>().await;
            }
            Ok(HeldFile {
                inner: UnixVfs.open(path, opts).await?,
                park: phase == 2,
                park_after_header: phase == 3,
                entered: Arc::clone(&self.entered),
                read_bytes: Arc::clone(&self.read_bytes),
            })
        }
        async fn metadata(&self, path: &Path) -> io::Result<Metadata> {
            UnixVfs.metadata(path).await
        }
        async fn symlink_metadata(&self, path: &Path) -> io::Result<Metadata> {
            UnixVfs.symlink_metadata(path).await
        }
        async fn set_permissions(&self, path: &Path, perm: Permissions) -> io::Result<()> {
            UnixVfs.set_permissions(path, perm).await
        }
        async fn create_dir(&self, path: &Path) -> io::Result<()> {
            UnixVfs.create_dir(path).await
        }
        async fn create_dir_all(&self, path: &Path) -> io::Result<()> {
            UnixVfs.create_dir_all(path).await
        }
        async fn remove_dir(&self, path: &Path) -> io::Result<()> {
            UnixVfs.remove_dir(path).await
        }
        async fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
            UnixVfs.remove_dir_all(path).await
        }
        async fn read_dir(&self, path: &Path) -> io::Result<ReadDir> {
            UnixVfs.read_dir(path).await
        }
        async fn remove_file(&self, path: &Path) -> io::Result<()> {
            UnixVfs.remove_file(path).await
        }
        async fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            UnixVfs.rename(from, to).await
        }
        async fn copy(&self, from: &Path, to: &Path) -> io::Result<u64> {
            UnixVfs.copy(from, to).await
        }
        async fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
            UnixVfs.hard_link(from, to).await
        }
        async fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
            UnixVfs.canonicalize(path).await
        }
        async fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
            UnixVfs.read_link(path).await
        }
        async fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
            UnixVfs.read(path).await
        }
        async fn read_to_string(&self, path: &Path) -> io::Result<String> {
            UnixVfs.read_to_string(path).await
        }
        async fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
            UnixVfs.write(path, bytes).await
        }
    }

    fn fixture() -> (PackIndex, HeldVfs, [Location; 3], Vec<u8>) {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("fgdb-pack-cancel-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = encode(&[(ObjectId([1; 32]), b"abc"), (ObjectId([2; 32]), b"defg")]);
        let other = encode(&[(ObjectId([9; 32]), b"other")]);
        let mut table = Table::default();
        for (filename, bytes, count) in [("a.pack", &bytes, 2), ("b.pack", &other, 1)] {
            let path = dir.join(filename);
            std::fs::write(&path, bytes).unwrap();
            let entries = decode_table(
                &bytes[HEADER_BYTES..HEADER_BYTES + count * ENTRY_BYTES],
                bytes.len() as u64,
            )
            .unwrap();
            PackIndex::insert(&mut table, path, bytes.len() as u64, entries);
        }
        let locations = [1, 2, 9].map(|id| table.objects[&ObjectId([id; 32])]);
        (
            PackIndex {
                dir,
                table: RwLock::new(table),
                ecs: None,
                cache_reads: true,
                resident: Mutex::new(0),
                whole_reads: std::sync::atomic::AtomicUsize::new(0),
                discovery_pool: None,
                _directory_charge: None,
            },
            HeldVfs {
                phase: AtomicU8::new(0),
                entered: Arc::new(AtomicBool::new(false)),
                read_bytes: Arc::new(AtomicUsize::new(0)),
            },
            locations,
            bytes,
        )
    }

    fn discovery_fixture(count: usize) -> (PathBuf, HeldVfs, Vec<u8>) {
        let (parent, vfs, _, _) = fixture();
        let dir = parent.dir.join("discovery");
        std::fs::create_dir_all(&dir).unwrap();
        let objects: Vec<_> = (0..count)
            .map(|at| {
                let mut id = [0; 32];
                id[..8].copy_from_slice(&(at as u64).to_le_bytes());
                (ObjectId(id), b"member".as_slice())
            })
            .collect();
        let bytes = encode(&objects);
        std::fs::write(dir.join(name(&bytes)), &bytes).unwrap();
        (dir, vfs, bytes)
    }

    fn buffered_entry_count(index: &PackIndex) -> usize {
        let table = index.table.read().unwrap();
        assert!(table.objects.is_empty());
        assert!(table.older.is_empty());
        let buffered = table.buffered.as_ref().unwrap();
        assert_eq!(buffered.entries.len(), buffered.entries.capacity());
        buffered.entries.len()
    }

    #[test]
    fn bounded_discovery_refuses_before_table_body_reads_and_refunds() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (dir, vfs, bytes) = discovery_fixture(512);
        let pool = MemoryPool::new(32 * 1024, 0).unwrap();
        let unrelated = pool.reserve(&cx, 1024).unwrap();
        assert!(matches!(
            runtime.block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir.clone(),
                None,
                pool.clone(),
            )),
            Err(StoreError::Extent(super::super::ExtentError::Memory(
                MemoryError::ResourceExhausted { .. }
            )))
        ));
        assert_eq!(vfs.read_bytes.load(SeqCst), HEADER_BYTES);
        assert_eq!(pool.used(), unrelated.bytes());
        drop(unrelated);
        assert_eq!(pool.used(), 0);

        let retained = discovery_path_bytes(&dir).unwrap()
            + discovery_path_bytes(&dir.join(name(&bytes))).unwrap()
            + 512 * size_of::<(ObjectId, Location)>()
            + size_of::<BufferedLocations>()
            + DISCOVERY_INDEX_OVERHEAD
            + 16 * size_of::<std::sync::atomic::AtomicU64>();
        let larger = MemoryPool::new(192 * 1024, 0).unwrap();
        let index = runtime
            .block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir,
                None,
                larger.clone(),
            ))
            .unwrap();
        assert_eq!(buffered_entry_count(&index), 512);
        assert_eq!(larger.used(), retained);
        drop(index);
        assert_eq!(larger.used(), 0);
    }

    #[test]
    fn bounded_discovery_retains_copy_locations_until_the_last_owner_drops() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (dir, vfs, _) = discovery_fixture(64);
        let extra = encode(&[
            (ObjectId([0; 32]), b"member"),
            (ObjectId([99; 32]), b"other"),
        ]);
        std::fs::write(dir.join(name(&extra)), &extra).unwrap();
        let pool = MemoryPool::new(1024 * 1024, 0).unwrap();
        let index = Arc::new(
            runtime
                .block_on(PackIndex::load_buffered_with_ecs(
                    &cx,
                    &vfs,
                    dir,
                    None,
                    pool.clone(),
                ))
                .unwrap(),
        );
        let copies = index.locate(ObjectId([0; 32]));
        let location = {
            let mut locations = copies.iter();
            let location = locations.next().unwrap();
            let older = locations.next().unwrap();
            assert!(location.pack > older.pack);
            assert!(locations.next().is_none());
            location
        };
        assert_eq!(
            runtime
                .block_on(index.read(&cx, &vfs, location, 64))
                .unwrap(),
            b"member"
        );
        assert_eq!(index.whole_reads(), 0);
        assert_eq!(*index.resident.lock().unwrap(), 0);
        let original = pool.used();
        let another = encode(&[(ObjectId([0; 32]), b"third copy")]);
        let path = index.dir().join(name(&another));
        std::fs::write(&path, &another).unwrap();
        index.published(&cx, path, &another).unwrap();
        assert_eq!(index.locate(ObjectId([0; 32])).iter().count(), 3);
        assert_eq!(copies.iter().count(), 2);
        let held = pool.used();
        assert!(held > original);
        drop(copies);
        assert!(pool.used() < held);
        let retained = pool.used();
        let clone = Arc::clone(&index);
        drop(index);
        assert_eq!(pool.used(), retained);
        drop(clone);
        assert_eq!(pool.used(), 0);
    }

    #[test]
    fn malformed_bounded_tables_release_entry_scratch_but_keep_seen_names_charged() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (dir, vfs, mut bytes) = discovery_fixture(64);
        let path = dir.join(name(&bytes));
        let original = bytes.clone();
        bytes[HEADER_BYTES + 32] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        let pool = MemoryPool::new(1024 * 1024, 0).unwrap();
        let index = runtime
            .block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir.clone(),
                None,
                pool.clone(),
            ))
            .unwrap();
        assert!(matches!(index.locate(ObjectId([0; 32])), Located::None));
        assert_eq!(index.table.read().unwrap().seen.len(), 1);
        let invalid_retained = pool.used();
        assert!(invalid_retained > 0);
        let before = vfs.read_bytes.load(SeqCst);
        assert!(!runtime.block_on(index.refresh(&cx, &vfs)).unwrap());
        assert_eq!(vfs.read_bytes.load(SeqCst), before);
        drop(index);
        assert_eq!(pool.used(), 0);

        std::fs::write(path, original).unwrap();
        let valid = runtime
            .block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir,
                None,
                pool.clone(),
            ))
            .unwrap();
        assert_eq!(buffered_entry_count(&valid), 64);
        assert!(pool.used() > invalid_retained);
        drop(valid);
        assert_eq!(pool.used(), 0);
    }

    #[test]
    fn cancelled_bounded_discovery_refunds_header_table_and_directory_owners() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (dir, vfs, _) = discovery_fixture(64);
        let pool = MemoryPool::new(1024 * 1024, 0).unwrap();
        let unrelated = pool.reserve(&cx, 1024).unwrap();
        for phase in [1, 2, 3] {
            vfs.phase.store(phase, SeqCst);
            vfs.entered.store(false, SeqCst);
            let mut pending_read = Box::pin(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir.clone(),
                None,
                pool.clone(),
            ));
            runtime.block_on(poll_fn(|cx| {
                assert!(pending_read.as_mut().poll(cx).is_pending());
                if vfs.entered.load(SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
            assert!(pool.used() > unrelated.bytes());
            drop(pending_read);
            assert_eq!(pool.used(), unrelated.bytes());
        }
        let index = runtime
            .block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir,
                None,
                pool.clone(),
            ))
            .unwrap();
        assert_eq!(buffered_entry_count(&index), 64);
        drop(index);
        assert_eq!(pool.used(), unrelated.bytes());
        drop(unrelated);
        assert_eq!(pool.used(), 0);
    }

    #[test]
    fn bounded_pack_publication_refuses_before_changing_locations_and_can_retry() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (dir, vfs, _) = discovery_fixture(1);
        let pool = MemoryPool::new(64 * 1024, 0).unwrap();
        let index = runtime
            .block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir.clone(),
                None,
                pool.clone(),
            ))
            .unwrap();
        let objects: Vec<_> = (1..=64)
            .map(|at| (ObjectId([at; 32]), b"new".as_slice()))
            .collect();
        let bytes = encode(&objects);
        let path = dir.join(name(&bytes));
        std::fs::write(&path, &bytes).unwrap();
        let held = pool.reserve(&cx, pool.available() - 1024).unwrap();
        let before = pool.used();
        assert!(matches!(
            index.published(&cx, path.clone(), &bytes),
            Err(StoreError::Extent(super::super::ExtentError::Memory(
                MemoryError::ResourceExhausted { .. }
            )))
        ));
        assert_eq!(pool.used(), before);
        assert_eq!(index.table.read().unwrap().seen.len(), 1);
        assert_eq!(buffered_entry_count(&index), 1);
        assert!(matches!(index.locate(ObjectId([1; 32])), Located::None));
        drop(held);
        index.published(&cx, path, &bytes).unwrap();
        assert_eq!(buffered_entry_count(&index), 65);
        assert!(matches!(index.locate(ObjectId([1; 32])), Located::One(_)));
        drop(index);
        assert_eq!(pool.used(), 0);
    }

    #[test]
    fn bounded_ecs_discovery_admits_header_and_repair_scratch() {
        use super::super::ecs_extent::{ExtentObjectKind, StrataEcsConfig, encode_extent};
        use fgdb_types::ids::DatabaseSecurityNamespaceId;

        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (dir, vfs, bytes) = discovery_fixture(64);
        let path = dir.join(name(&bytes));
        let config = StrataEcsConfig::new([0xa1; 32]);
        let namespace = DatabaseSecurityNamespaceId([0xa2; 32]);
        let mut encoded = encode_extent(
            &config,
            namespace,
            ExtentObjectKind::Pack,
            pack_id_from_path(&path).unwrap(),
            &bytes,
        )
        .unwrap();
        std::fs::write(&path, &encoded).unwrap();
        let small = MemoryPool::new(32 * 1024, 0).unwrap();
        assert!(matches!(
            runtime.block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir.clone(),
                Some((config.clone(), namespace)),
                small.clone(),
            )),
            Err(StoreError::Extent(super::super::ExtentError::Memory(
                MemoryError::ResourceExhausted { .. }
            )))
        ));
        assert_eq!(small.used(), 0);

        // This allowance fits the healthy table and its frame scratch. The
        // damaged version needs the separate RaptorQ repair reservation.
        let pool = MemoryPool::new(192 * 1024, 0).unwrap();
        let healthy = runtime
            .block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir.clone(),
                Some((config.clone(), namespace)),
                pool.clone(),
            ))
            .unwrap();
        assert_eq!(buffered_entry_count(&healthy), 64);
        drop(healthy);
        assert_eq!(pool.used(), 0);

        // FGEC V1's first ciphertext follows its 128-byte header and 32-byte
        // frame digest. Only that ciphertext changes; repair symbols survive.
        encoded[128 + 32 + 3] ^= 0xff;
        std::fs::write(&path, encoded).unwrap();
        let control = runtime
            .block_on(PackIndex::load_with_ecs(
                &cx,
                &vfs,
                dir.clone(),
                Some((config.clone(), namespace)),
            ))
            .unwrap();
        assert_eq!(control.table.read().unwrap().objects.len(), 64);
        let refusal = runtime
            .block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir.clone(),
                Some((config.clone(), namespace)),
                pool.clone(),
            ))
            .map(drop)
            .expect_err("the damaged frame requires additional repair workspace");
        assert!(
            matches!(
                refusal,
                StoreError::Extent(super::super::ExtentError::Memory(
                    MemoryError::ResourceExhausted { .. }
                ))
            ),
            "{refusal:?}"
        );
        assert_eq!(pool.used(), 0);

        let repair_pool = MemoryPool::new(512 * 1024, 0).unwrap();
        let repaired = runtime
            .block_on(PackIndex::load_buffered_with_ecs(
                &cx,
                &vfs,
                dir,
                Some((config, namespace)),
                repair_pool.clone(),
            ))
            .unwrap();
        assert_eq!(buffered_entry_count(&repaired), 64);
        drop(repaired);
        assert_eq!(repair_pool.used(), 0);
    }

    #[test]
    fn dropping_a_whole_pack_read_at_open_or_data_refunds_only_its_reservation() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (index, vfs, locations, bytes) = fixture();
        assert_eq!(
            runtime
                .block_on(index.read(&cx, &vfs, locations[2], 100))
                .unwrap(),
            b"other"
        );
        let retained = *index.resident.lock().unwrap();
        for phase in [1, 2, 1, 2] {
            vfs.entered.store(false, SeqCst);
            vfs.phase.store(phase, SeqCst);
            let before = index.whole_reads();
            let mut future = Box::pin(index.read(&cx, &vfs, locations[0], 100));
            runtime.block_on(poll_fn(|cx| {
                assert!(future.as_mut().poll(cx).is_pending());
                if vfs.entered.load(SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
            assert_eq!(*index.resident.lock().unwrap(), retained + bytes.len());
            assert_eq!(index.whole_reads(), before + 1);
            // A simultaneous object read neither steals nor refunds the loader's bytes.
            assert_eq!(
                runtime
                    .block_on(index.read(&cx, &vfs, locations[1], 100))
                    .unwrap(),
                b"defg"
            );
            assert_eq!(index.whole_reads(), before + 1);
            drop(future);
            assert_eq!(*index.resident.lock().unwrap(), retained);
            assert!(matches!(
                *index.packs()[0].slot.lock().unwrap(),
                Slot::Empty
            ));
            assert_eq!(index.resident_packs(), 1);
        }
        let before = index.whole_reads();
        assert_eq!(
            runtime
                .block_on(index.read(&cx, &vfs, locations[0], 100))
                .unwrap(),
            b"abc"
        );
        assert_eq!(
            runtime
                .block_on(index.read(&cx, &vfs, locations[1], 100))
                .unwrap(),
            b"defg"
        );
        assert_eq!(
            index.whole_reads(),
            before + 1,
            "retry repopulates the whole-pack cache"
        );
        assert_eq!(*index.resident.lock().unwrap(), retained + bytes.len());
        index.release();
        assert_eq!(
            *index.resident.lock().unwrap(),
            0,
            "published bytes are refunded exactly once"
        );
    }

    #[test]
    fn release_and_rearm_during_loading_do_not_take_the_reservation() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (index, vfs, locations, bytes) = fixture();
        vfs.phase.store(1, SeqCst);
        let mut future = Box::pin(index.read(&cx, &vfs, locations[0], 100));
        runtime.block_on(poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            assert!(vfs.entered.load(SeqCst));
            Poll::Ready(())
        }));
        index.release();
        index.rearm([ObjectId([1; 32]), ObjectId([2; 32])]);
        assert_eq!(*index.resident.lock().unwrap(), bytes.len());
        drop(future);
        assert_eq!(*index.resident.lock().unwrap(), 0);
        assert_eq!(
            runtime
                .block_on(index.read(&cx, &vfs, locations[0], 100))
                .unwrap(),
            b"abc"
        );
        index.release();
        assert_eq!(*index.resident.lock().unwrap(), 0);
    }

    #[test]
    fn invalid_pack_length_refunds_and_the_next_read_retries() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (index, vfs, locations, bytes) = fixture();
        let path = index.packs()[0].path.clone();
        std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert!(
            runtime
                .block_on(index.read(&cx, &vfs, locations[0], 100))
                .is_err()
        );
        assert_eq!(*index.resident.lock().unwrap(), 0);
        assert!(matches!(
            *index.packs()[0].slot.lock().unwrap(),
            Slot::Empty
        ));
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            runtime
                .block_on(index.read(&cx, &vfs, locations[0], 100))
                .unwrap(),
            b"abc"
        );
        assert_eq!(index.whole_reads(), 2);
        assert_eq!(*index.resident.lock().unwrap(), bytes.len());
    }

    #[test]
    fn host_file_view_inspects_pack_table_and_reads_bounded_member_slices() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (index, _vfs, _locations, bytes) = fixture();
        let path = index.packs()[0].path.clone();

        let table = inspect_host_pack_table(&cx, &path)
            .expect("host pack inspection succeeds")
            .expect("valid FGPK pack table");
        assert_eq!(table.len(), 2);
        assert_eq!(table[0].0, ObjectId([1; 32]));
        assert_eq!(table[1].0, ObjectId([2; 32]));

        let first = read_host_pack_slice(&cx, &path, table[0].1, table[0].2, 100)
            .expect("first packed member slice");
        assert_eq!(first, b"abc");
        let second = read_host_pack_slice(&cx, &path, table[1].1, table[1].2, 100)
            .expect("second packed member slice");
        assert_eq!(second, b"defg");

        // Zero-length, oversized, and out-of-range slices fail closed via VFS range planning.
        assert!(matches!(
            read_host_pack_slice(&cx, &path, table[0].1, 0, 100),
            Err(StoreError::Io(ref io)) if io.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            read_host_pack_slice(&cx, &path, table[1].1, table[1].2, 3),
            Err(StoreError::ObjectTooLarge {
                limit: 3,
                observed: 4,
            })
        ));
        assert!(matches!(
            read_host_pack_slice(&cx, &path, bytes.len() as u64, 1, 100),
            Err(StoreError::Io(ref io)) if io.kind() == io::ErrorKind::UnexpectedEof
        ));

        // Truncated header returns Ok(None) rather than panicking or reading past EOF.
        std::fs::write(&path, &bytes[..HEADER_BYTES - 1]).unwrap();
        assert!(
            inspect_host_pack_table(&cx, &path)
                .expect("short file inspected cleanly")
                .is_none()
        );
    }

    #[test]
    fn uncached_member_reads_bypass_resident_payloads_and_observe_physical_damage() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let (index, vfs, locations, bytes) = fixture();
        let pack = Arc::clone(&index.packs()[0]);

        assert_eq!(
            runtime
                .block_on(index.read_uncached(&cx, &vfs, locations[0], 100, None))
                .unwrap(),
            b"abc"
        );
        assert_eq!(index.whole_reads(), 0);
        assert_eq!(*index.resident.lock().unwrap(), 0);
        assert!(matches!(*pack.slot.lock().unwrap(), Slot::Empty));

        // Establish a healthy whole-pack cache independently of the uncached
        // reader. It remains resident throughout the selected-object reads.
        assert_eq!(
            runtime
                .block_on(index.read(&cx, &vfs, locations[1], 100))
                .unwrap(),
            b"defg"
        );
        assert_eq!(index.whole_reads(), 1);
        assert_eq!(*index.resident.lock().unwrap(), bytes.len());
        assert!(matches!(*pack.slot.lock().unwrap(), Slot::Loaded(_)));

        // A healthy member must still reach the VFS even when its entire pack
        // is already cached. Parking open distinguishes this from a cache hit.
        vfs.phase.store(1, SeqCst);
        let mut pending_read = Box::pin(index.read_uncached(&cx, &vfs, locations[0], 100, None));
        runtime.block_on(poll_fn(|cx| {
            assert!(pending_read.as_mut().poll(cx).is_pending());
            assert!(vfs.entered.load(SeqCst));
            Poll::Ready(())
        }));
        drop(pending_read);
        assert_eq!(
            runtime
                .block_on(index.read_uncached(&cx, &vfs, locations[0], 100, None))
                .unwrap(),
            b"abc"
        );
        assert_eq!(index.whole_reads(), 1);
        assert_eq!(*index.resident.lock().unwrap(), bytes.len());
        assert!(matches!(*pack.slot.lock().unwrap(), Slot::Loaded(_)));

        // Damage only the last member after the cache was populated. The
        // ordinary cache still has its original bytes, but an uncached source
        // must observe the physical short read instead of borrowing them.
        std::fs::write(&pack.path, &bytes[..bytes.len() - 1]).unwrap();
        assert_eq!(
            runtime
                .block_on(index.read(&cx, &vfs, locations[1], 100))
                .unwrap(),
            b"defg"
        );
        assert!(matches!(
            runtime.block_on(index.read_uncached(&cx, &vfs, locations[1], 100, None)),
            Err(StoreError::Io(ref error)) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert_eq!(index.whole_reads(), 1);
        assert_eq!(*index.resident.lock().unwrap(), bytes.len());
        assert!(matches!(*pack.slot.lock().unwrap(), Slot::Loaded(_)));

        std::fs::write(&pack.path, &bytes).unwrap();
        assert_eq!(
            runtime
                .block_on(index.read_uncached(&cx, &vfs, locations[1], 100, None))
                .unwrap(),
            b"defg"
        );
        assert_eq!(index.whole_reads(), 1);
        assert_eq!(*index.resident.lock().unwrap(), bytes.len());
    }
}
