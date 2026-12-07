//! Archives read in place: tar (plain or compressed) and zip.

use crate::{map, Entry, Store};
use memmap2::Mmap;
use nixcavate_core::time::secs_from_civil;
use std::collections::HashMap;
use std::fs;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Cursor, Read};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// A kept tar entry up to this size stays in memory; a larger one is spooled to scratch.
const MEMORY_ENTRY: u64 = 1 << 20;
/// Once this much is held in memory, every further kept entry is spooled.
const MEMORY_TOTAL: u64 = 512 << 20;
/// What an archive of `archive_len` bytes may keep in memory and scratch together: the
/// expansion limit times its size, at least 1 GiB. Sizes declared inside an archive are
/// attacker-controlled (a few kilobytes of tar or zip can claim terabytes), so what is kept
/// outside the archive is budgeted; entries past the budget are listed but not readable.
pub(crate) fn keep_budget(archive_len: u64) -> u64 {
    crate::expansion_budget(archive_len, 1 << 30)
}

/// Memory an xz stream may ask for. Real archives use a dictionary of at most 64 MiB.
const XZ_MEMORY: u64 = 256 << 20;

/// Files to keep from a compressed tar although no artifact reads them: the places an intruder
/// leaves tools and results (`/tmp`, `/dev/shm`, home directories). A compressed tar is read
/// once, front to back, so whatever is not kept as it passes is gone; this keeps a bounded
/// amount of it for file triage. Sizes come from the archive and are not trusted: one file
/// and the whole selection each have a budget, and a file past either is listed but not kept.
pub struct Retention<'a> {
    /// Decides by path whether a file is wanted.
    pub wanted: &'a (dyn Fn(&str) -> bool + Sync),
    /// The largest single file kept.
    pub max_file: u64,
    /// The most kept in all, over every archive of the run.
    pub max_total: u64,
    used: AtomicU64,
    skipped_files: AtomicU64,
    skipped_bytes: AtomicU64,
}

impl<'a> Retention<'a> {
    pub fn new(wanted: &'a (dyn Fn(&str) -> bool + Sync), max_file: u64, max_total: u64) -> Self {
        Retention {
            wanted,
            max_file,
            max_total,
            used: AtomicU64::new(0),
            skipped_files: AtomicU64::new(0),
            skipped_bytes: AtomicU64::new(0),
        }
    }

    /// True when the file is wanted and fits both budgets; its size is then counted.
    fn admit(&self, path: &str, size: u64) -> bool {
        if !(self.wanted)(path) {
            return false;
        }
        let fits = size <= self.max_file && self.reserve(size);
        if !fits {
            self.skipped_files.fetch_add(1, Ordering::Relaxed);
            self.skipped_bytes.fetch_add(size, Ordering::Relaxed);
        }
        fits
    }

    /// Counts `size` against the total budget, if it still fits.
    fn reserve(&self, size: u64) -> bool {
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let Some(total) = used.checked_add(size).filter(|total| *total <= self.max_total) else { return false };
            match self.used.compare_exchange_weak(used, total, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(now) => used = now,
            }
        }
    }

    /// Bytes kept so far.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// The wanted files that were not kept because they were over a budget: how many, and
    /// their size in all.
    pub fn skipped(&self) -> (u64, u64) {
        (self.skipped_files.load(Ordering::Relaxed), self.skipped_bytes.load(Ordering::Relaxed))
    }
}

pub(crate) struct Listing {
    pub entries: Vec<Entry>,
    /// The archive, for entries stored as ranges of it. A compressed tar is streamed from the
    /// file instead, so none of its (large) mapped pages stay resident for the whole run.
    pub map: Option<Arc<Mmap>>,
    pub warnings: Vec<String>,
}

pub(crate) fn xz_decoder<R: BufRead>(data: R) -> io::Result<xz2::bufread::XzDecoder<R>> {
    let stream =
        xz2::stream::Stream::new_stream_decoder(XZ_MEMORY, xz2::stream::CONCATENATED).map_err(io::Error::other)?;
    Ok(xz2::bufread::XzDecoder::new_stream(data, stream))
}

/// CatScale keeps the files it collects as tar.gz archives inside its output folder
/// (`catscale_out/Logs/<host>-<date>-<time>-var-log.tar.gz`, `.../hidden-user-home-dir.tar.gz`),
/// each holding paths from the host's root. For such an archive: the path of the output folder
/// and the host named in the file name (empty when it names none).
pub(crate) fn catscale_archive(path: &str) -> Option<(&str, &str)> {
    const FOLDER: &str = "catscale_out/";
    let at = path.find(FOLDER).filter(|&at| at == 0 || path[..at].ends_with('/'))?;
    let name = path.strip_suffix(".tar.gz")?.rsplit('/').next()?;
    // `<host>-YYYYMMDD-HHMM-<what>`: the host is what precedes the date.
    let dated = |rest: &str| {
        let b = rest.as_bytes();
        b.len() > 14
            && b[0] == b'-'
            && b[9] == b'-'
            && b[14] == b'-'
            && [&b[1..9], &b[10..14]].concat().iter().all(u8::is_ascii_digit)
    };
    let host = name.char_indices().find(|&(i, _)| dated(&name[i..])).map_or("", |(i, _)| &name[..i]);
    Some((&path[..at + FOLDER.len() - 1], host))
}

/// A UAC collection inside another archive (`uac-<host>-<os>-<time>.tar.gz`, wrapped for
/// transfer): the folder its entries are listed under, which is its name without `.tar.gz`.
pub(crate) fn wrapped_uac(path: &str) -> Option<&str> {
    let stem = path.strip_suffix(".tar.gz")?;
    stem.rsplit('/').next().filter(|name| name.starts_with("uac-")).map(|_| stem)
}

/// Lists a tar.gz held in memory, as [`open`] lists one on disk.
pub(crate) fn nested_tar_gz(
    data: &[u8],
    keep: &dyn Fn(&str) -> bool,
    retention: Option<&Retention>,
    scratch: &Path,
    warnings: &mut Vec<String>,
) -> io::Result<Vec<Entry>> {
    tar_entries(flate2::read::MultiGzDecoder::new(data), None, keep, retention, scratch, data.len() as u64, warnings)
}

/// Compressed streams a tar archive may be wrapped in.
#[derive(Clone, Copy)]
enum Compression {
    Gzip,
    Zstd,
    Xz,
    Bzip2,
}

/// What `data` starts like, judging by its first bytes.
fn compression(data: &[u8]) -> Option<Compression> {
    if data.starts_with(&[0x1f, 0x8b]) {
        Some(Compression::Gzip)
    } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Some(Compression::Zstd)
    } else if data.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Some(Compression::Xz)
    } else if data.starts_with(b"BZh") && data.get(4..10) == Some(&[0x31, 0x41, 0x59, 0x26, 0x53, 0x59]) {
        Some(Compression::Bzip2)
    } else {
        None
    }
}

/// The decompressed stream of `reader`.
fn decompress<'a, R: BufRead + 'a>(kind: Compression, reader: R) -> io::Result<Box<dyn Read + 'a>> {
    Ok(match kind {
        Compression::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(reader)),
        Compression::Zstd => Box::new(zstd::stream::read::Decoder::with_buffer(reader)?),
        Compression::Xz => Box::new(xz_decoder(reader)?),
        Compression::Bzip2 => Box::new(bzip2::bufread::MultiBzDecoder::new(reader)),
    })
}

/// The decompressed stream of the file at `path`, read through a buffer rather than a mapping.
fn decompressed_file(kind: Compression, path: &Path) -> io::Result<Box<dyn Read>> {
    decompress(kind, BufReader::with_capacity(1 << 20, File::open(path)?))
}

/// A compressed tar at least this large is streamed from the file instead of read through a
/// mapping. The mapped input stays resident for the whole run (reclaimable, but counted in the
/// process's resident size: 2.9 GB for a 2.9 GB collection), while a buffered read costs
/// about 10% more of the listing time on a cached file; below this size the mapping is cheaper.
const STREAM_FROM: u64 = 2 << 30;

pub(crate) fn open(
    path: &Path,
    keep: &dyn Fn(&str) -> bool,
    retention: Option<&Retention>,
    scratch: &Path,
) -> io::Result<Listing> {
    open_streaming_from(path, keep, retention, scratch, STREAM_FROM)
}

fn open_streaming_from(
    path: &Path,
    keep: &dyn Fn(&str) -> bool,
    retention: Option<&Retention>,
    scratch: &Path,
    stream_from: u64,
) -> io::Result<Listing> {
    if fs::metadata(path)?.len() == 0 {
        return Err(io::Error::other("empty file"));
    }
    let map = Arc::new(map(path)?);
    let data: &[u8] = &map;
    let mut warnings = Vec::new();
    let mut keep_map = true;
    let entries = if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        zip_entries(data)?
    } else if let Some(kind) = compression(data) {
        // The archive is read once, front to back, and nothing in a compressed tar is later
        // served as a range of the mapping, so a large one is streamed from the file and the
        // mapping is not kept.
        let stream = if data.len() as u64 >= stream_from {
            keep_map = false;
            decompressed_file(kind, path)?
        } else {
            decompress(kind, data)?
        };
        // A compressed disk image or log is a common thing to pass by mistake. It fails as a
        // tar, or, when it starts with zeros, reads as an empty one.
        let listed = tar_entries(stream, None, keep, retention, scratch, data.len() as u64, &mut warnings);
        if !matches!(&listed, Ok(entries) if !entries.is_empty()) {
            let mut head = Vec::new();
            let read = decompress(kind, data).ok().map(|s| s.take(512).read_to_end(&mut head));
            if matches!(read, Some(Ok(_))) && head.get(257..262) != Some(b"ustar") {
                return Err(io::Error::other(
                    "a compressed file that is not a tar archive (decompress a compressed disk image first)",
                ));
            }
        }
        listed?
    } else if data.get(257..262) == Some(b"ustar") {
        tar_entries(Cursor::new(data), Some(data.len()), keep, retention, scratch, data.len() as u64, &mut warnings)?
    } else {
        return Err(io::Error::other("not a directory, disk image, tar or zip archive"));
    };
    Ok(Listing { entries, map: keep_map.then_some(map), warnings })
}

/// Lists a tar stream. `mapped_len` is set for a plain tar, whose entries are then served as
/// ranges of the mapped file instead of being copied.
fn tar_entries(
    reader: impl Read,
    mapped_len: Option<usize>,
    keep: &dyn Fn(&str) -> bool,
    retention: Option<&Retention>,
    scratch: &Path,
    archive_len: u64,
    warnings: &mut Vec<String>,
) -> io::Result<Vec<Entry>> {
    let budget = keep_budget(mapped_len.map_or(archive_len, |len| len as u64));
    let mut entries = Vec::new();
    // (index of the link entry, archive path of its target)
    let mut hard_links = Vec::new();
    let (mut in_memory, mut kept, mut spooled, mut over_budget) = (0u64, 0u64, 0usize, 0u64);
    let mut archive = tar::Archive::new(reader);
    // An archive that ends early or is damaged part-way (an interrupted copy) still holds what
    // came before: that is read, and the damage is reported, instead of refusing all of it.
    let mut cut: Option<io::Error> = None;
    macro_rules! or_cut {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(error) if ends_early(&error) => {
                    cut = Some(error);
                    break;
                }
                Err(error) => return Err(error),
            }
        };
    }
    for item in archive.entries()? {
        let mut item = or_cut!(item);
        let header = item.header();
        let kind = header.entry_type();
        let path = or_cut!(item.path()).to_string_lossy().trim_start_matches("./").trim_matches('/').to_string();
        let mut entry = Entry {
            path,
            size: item.size(),
            // Clamped: a forged time far in the future must not overflow later arithmetic.
            mtime: header.mtime().unwrap_or(0).min(MAX_MTIME) as i64,
            mode: header.mode().unwrap_or(0),
            uid: header.uid().unwrap_or(0) as u32,
            gid: header.gid().unwrap_or(0) as u32,
            link: None,
            store: Store::Dropped,
        };
        if kind.is_symlink() || kind.is_hard_link() {
            let Some(target) = or_cut!(item.link_name()) else { continue };
            let target = target.to_string_lossy();
            entry.size = 0;
            if kind.is_hard_link() {
                hard_links.push((entries.len(), target.trim_start_matches("./").trim_matches('/').to_string()));
            } else {
                entry.link = Some(target.into_owned());
            }
        } else if kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse() {
            let start = item.raw_file_position() as usize;
            let range = start..start.saturating_add(entry.size as usize);
            // A member that runs past the end of a plain tar: the file was cut inside it.
            if mapped_len.is_some_and(|len| range.end > len) {
                cut = Some(io::Error::new(io::ErrorKind::UnexpectedEof, "the archive ends inside a member"));
                break;
            }
            entry.store = match mapped_len {
                Some(len) if !kind.is_gnu_sparse() && range.end <= len => Store::Slice(range),
                // Not read by any artifact: kept only if file triage wants it and it fits the budget.
                _ if !keep(&entry.path) && !retention.is_some_and(|r| r.admit(&entry.path, entry.size)) => {
                    Store::Dropped
                }
                _ if kept.saturating_add(entry.size) > budget => {
                    over_budget += 1;
                    Store::Dropped
                }
                _ if entry.size <= MEMORY_ENTRY && in_memory + entry.size <= MEMORY_TOTAL => {
                    let mut bytes = Vec::with_capacity(entry.size as usize);
                    or_cut!(item.read_to_end(&mut bytes));
                    or_cut!(whole(bytes.len() as u64, entry.size));
                    in_memory += entry.size;
                    kept += entry.size;
                    Store::Memory(bytes.into())
                }
                _ => {
                    fs::create_dir_all(scratch)?;
                    let spool = scratch.join(format!("{spooled}.spool"));
                    spooled += 1;
                    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&spool)?;
                    let copied = or_cut!(io::copy(&mut item, &mut file));
                    or_cut!(whole(copied, entry.size));
                    kept += copied;
                    Store::File(spool)
                }
            };
        } else {
            continue;
        }
        entries.push(entry);
    }
    // A hard link names another member of the archive: it becomes a second name for the same
    // bytes. (A symlink target, by contrast, is a path on the collected host.)
    let by_path: HashMap<&str, usize> = entries.iter().enumerate().map(|(i, e)| (e.path.as_str(), i)).collect();
    let resolved: Vec<(usize, Option<usize>)> =
        hard_links.iter().map(|(link, target)| (*link, by_path.get(target.as_str()).copied())).collect();
    for (link, target) in resolved {
        if let Some(target) = target {
            entries[link].size = entries[target].size;
            entries[link].store = entries[target].store.clone();
        }
    }
    if let Some(error) = cut {
        // Nothing before the damage: this is not an archive that can be read at all.
        if entries.is_empty() {
            return Err(error);
        }
        warnings.push(format!(
            "the archive is damaged or ends early ({error}): the {} entries before that point were read, and \
             everything after it is missing",
            entries.len()
        ));
    }
    if over_budget > 0 {
        warnings.push(format!(
            "{over_budget} archive entries were not kept: together they expand past {} MiB, which is the \
             --max-expansion limit for this archive; raise it or pass 0 if the evidence is trusted",
            budget >> 20
        ));
    }
    Ok(entries)
}

/// A member read to fewer bytes than its header says was cut off.
fn whole(read: u64, size: u64) -> io::Result<()> {
    if read < size {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the archive ends inside a member"));
    }
    Ok(())
}

/// True for the errors a cut-off or corrupted archive gives when it is read: the stream ends
/// inside a member, or the compressed data stops making sense. A full disk or a file that
/// cannot be opened is not one of them.
fn ends_early(error: &io::Error) -> bool {
    if matches!(error.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData) {
        return true;
    }
    let text = error.to_string().to_ascii_lowercase();
    ["unexpected eof", "incomplete", "corrupt", "invalid", "checksum", "crc"].iter().any(|word| text.contains(word))
}

/// 9999-12-31, in seconds: no real collection is newer.
const MAX_MTIME: u64 = 253_402_300_799;

/// Lists a zip from its central directory. Entries are read later straight from the mapped
/// file, so tasks decompress in parallel without sharing a reader.
fn zip_entries(data: &[u8]) -> io::Result<Vec<Entry>> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).map_err(io::Error::other)?;
    let mut entries = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let file = archive.by_index_raw(index).map_err(io::Error::other)?;
        if file.is_dir() {
            continue;
        }
        let Ok(name) = file.name() else { continue };
        let range = file.data_start().and_then(|start| {
            let start = usize::try_from(start).ok()?;
            let end = start.checked_add(usize::try_from(file.compressed_size()).ok()?)?;
            (end <= data.len()).then_some(start..end)
        });
        let store = match (range, file.compression(), file.encrypted()) {
            (Some(range), zip::CompressionMethod::Stored, false) => Store::Slice(range),
            (Some(range), zip::CompressionMethod::Deflated, false) => Store::Deflated(range),
            _ => Store::Dropped,
        };
        // The format's zero time, 1980-01-01, is what a tool writes when it records no time.
        let stamped = file.last_modified().filter(|t| (t.year(), t.month(), t.day()) != (1980, 1, 1));
        let mtime = stamped.and_then(|t| {
            // Zip times are local with no zone; they are read as UTC, which is close enough
            // for their one use (inferring a log's year).
            secs_from_civil(
                t.year() as i64,
                t.month() as u32,
                t.day() as u32,
                t.hour() as u32,
                t.minute() as u32,
                t.second() as u32,
            )
        });
        let mut entry = Entry {
            path: name.trim_start_matches("./").trim_matches('/').to_string(),
            size: file.size(),
            mtime: mtime.unwrap_or(0),
            mode: file.unix_mode().unwrap_or(0),
            uid: 0,
            gid: 0,
            link: None,
            store,
        };
        if file.is_symlink() {
            // A zip symlink stores its target as the entry's content.
            let target = match &entry.store {
                Store::Slice(range) => Some(data[range.clone()].iter().take(4096).copied().collect::<Vec<u8>>()),
                Store::Deflated(range) => {
                    let mut out = Vec::new();
                    flate2::read::DeflateDecoder::new(&data[range.clone()])
                        .take(4096)
                        .read_to_end(&mut out)
                        .ok()
                        .map(|_| out)
                }
                _ => None,
            };
            let Some(target) = target else { continue };
            entry.link = Some(String::from_utf8_lossy(&target).into_owned());
            entry.size = 0;
            entry.store = Store::Dropped;
        }
        entries.push(entry);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_gz() -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, body) in
            [("[root]/etc/passwd", &b"root:x:0:0::/root:/bin/sh\n"[..]), ("[root]/big", &[7u8; 3 << 20])]
        {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, body).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        io::Write::write_all(&mut gz, &tar).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn streamed_and_mapped_listings_agree() {
        let dir = std::env::temp_dir().join(format!("nixcavate-archive-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("c.tar.gz");
        fs::write(&file, tar_gz()).unwrap();
        let keep = |_: &str| true;
        let listed = |stream_from: u64| {
            open_streaming_from(&file, &keep, None, &dir.join(format!("scratch{stream_from}")), stream_from).unwrap()
        };
        let (mapped, streamed) = (listed(u64::MAX), listed(0));
        assert!(mapped.map.is_some() && streamed.map.is_none());
        let shape = |l: &Listing| l.entries.iter().map(|e| (e.path.clone(), e.size)).collect::<Vec<_>>();
        assert_eq!(shape(&mapped), shape(&streamed));
        assert_eq!(shape(&streamed), [("[root]/etc/passwd".to_string(), 26), ("[root]/big".to_string(), 3 << 20)]);
        // Small entries stay in memory, large ones are spooled; both kinds are readable.
        assert!(matches!(streamed.entries[0].store, Store::Memory(_)));
        assert!(matches!(&streamed.entries[1].store, Store::File(p) if fs::read(p).unwrap().len() == 3 << 20));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An archive cut off part-way (an interrupted copy) gives what came before the cut and a
    /// warning, compressed or not; one that is damaged from its first member is still refused.
    #[test]
    fn an_archive_that_ends_early_gives_what_precedes_the_cut() {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, size) in
            [("[root]/etc/passwd", 26usize), ("[root]/etc/hostname", 6), ("[root]/var/log/big.log", 200_000)]
        {
            let mut header = tar::Header::new_gnu();
            header.set_size(size as u64);
            header.set_mode(0o644);
            header.set_cksum();
            // Bytes that do not compress, so that cutting the compressed file cuts this member.
            let body: Vec<u8> = (0..size).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
            builder.append_data(&mut header, name, &body[..]).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        io::Write::write_all(&mut gz, &tar).unwrap();
        let gz = gz.finish().unwrap();
        let dir = std::env::temp_dir().join(format!("nixcavate-cut-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let keep = |_: &str| true;
        let names = |listing: &Listing| listing.entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>();

        for (name, bytes) in [("cut.tar.gz", &gz[..gz.len() / 2]), ("cut.tar", &tar[..tar.len() / 2])] {
            let file = dir.join(name);
            fs::write(&file, bytes).unwrap();
            let listing = open(&file, &keep, None, &dir.join(format!("{name}.scratch"))).unwrap();
            assert_eq!(names(&listing), ["[root]/etc/passwd", "[root]/etc/hostname"], "{name}");
            assert!(
                listing.warnings.iter().any(|w| w.contains("ends early") && w.contains("the 2 entries before")),
                "{name}: {:?}",
                listing.warnings
            );
        }
        // Whole archives carry no such warning.
        let file = dir.join("whole.tar.gz");
        fs::write(&file, &gz).unwrap();
        let listing = open(&file, &keep, None, &dir.join("whole.scratch")).unwrap();
        assert_eq!(listing.entries.len(), 3);
        assert!(listing.warnings.is_empty(), "{:?}", listing.warnings);
        // Cut inside the first member: nothing to give.
        let file = dir.join("nothing.tar.gz");
        fs::write(&file, &gz[..40]).unwrap();
        assert!(open(&file, &keep, None, &dir.join("nothing.scratch")).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// What no artifact reads is dropped from a compressed tar, unless file triage wants it and
    /// it fits the budgets: one file, and everything together.
    #[test]
    fn a_bounded_selection_of_unrequested_files_is_retained() {
        let mut builder = tar::Builder::new(Vec::new());
        let files: [(&str, usize); 5] = [
            ("[root]/etc/passwd", 26),
            ("[root]/tmp/tool.class", 400),
            ("[root]/tmp/huge.bin", 5000),
            ("[root]/tmp/second.sh", 400),
            ("[root]/usr/share/doc/readme", 100),
        ];
        for (name, size) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(size as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, name, &vec![b'x'; size][..]).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        io::Write::write_all(&mut gz, &tar).unwrap();
        let dir = std::env::temp_dir().join(format!("nixcavate-retention-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("c.tar.gz");
        fs::write(&file, gz.finish().unwrap()).unwrap();

        let keep = |path: &str| path.ends_with("etc/passwd");
        let wanted = |path: &str| path.contains("/tmp/");
        let kept = |listing: &Listing| -> Vec<String> {
            listing.entries.iter().filter(|e| !matches!(e.store, Store::Dropped)).map(|e| e.path.clone()).collect()
        };
        let plain = open(&file, &keep, None, &dir.join("a")).unwrap();
        assert_eq!(kept(&plain), ["[root]/etc/passwd"]);
        assert_eq!(plain.entries.len(), 5, "dropped entries are still listed");

        // 1000 bytes per file: the 5000-byte file is listed, not kept.
        let retention = Retention::new(&wanted, 1000, 10_000);
        let listing = open(&file, &keep, Some(&retention), &dir.join("b")).unwrap();
        assert_eq!(kept(&listing), ["[root]/etc/passwd", "[root]/tmp/tool.class", "[root]/tmp/second.sh"]);
        assert_eq!((retention.used(), retention.skipped()), (800, (1, 5000)));

        // 500 bytes in all: the first wanted file fits, the second does not.
        let retention = Retention::new(&wanted, 1000, 500);
        let listing = open(&file, &keep, Some(&retention), &dir.join("c")).unwrap();
        assert_eq!(kept(&listing), ["[root]/etc/passwd", "[root]/tmp/tool.class"]);
        assert_eq!(retention.skipped(), (2, 5400));
        fs::remove_dir_all(&dir).unwrap();
    }
}
