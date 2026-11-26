//! VibeCopy-cli.exe's administrators-only record: the elevated-shell rule (2026-11-26).
//!
//! In a shell that is elevated (or cannot tell: fail closed), every file of VibeCopy's own data
//! folder (plans, a run's head and journal, its temporary names) can be written by ANY unelevated
//! program of the account, and a plan's digest can be recomputed by anyone. So nothing an elevated
//! command does may rest on such a file alone: an elevated token writes into Windows, Program Files,
//! ProgramData and every other admin-only folder, so a rewritten plan or journal would hand an
//! unelevated program the admin's rights. This module keeps the few facts that make the files
//! trustworthy again where no unelevated program can write or read them:
//!
//! - `plan-<plan id>` = `<SHA-256 of the plan file's exact bytes> <made, ms>`: written by an
//!   elevated `plan` before its file is saved (the bytes it writes, hashed in memory); an elevated
//!   `apply` (or `start apply`) requires it to match the bytes it read and acts on, and uses it up
//!   before the first change. A plan made without admin rights has none: an elevated apply refuses
//!   it (`plan_unbound`), so it never gains the admin's rights.
//! - `run-<run id>` = `<the plan's SHA-256> <the run's journal key, 64 hex> <made, ms>`: written by
//!   the elevated apply as it starts the run. Every journal line an elevated command writes for
//!   that run carries an HMAC-SHA256 under that key (over the run id, the attempt, the line's place
//!   and the line); an elevated resume, discard or undo requires the record (`no_record`), the plan
//!   to hash to it, and every whole line of the journal to carry its tag (`run_damaged`): a planted
//!   or edited line can make them write, replace, move or delete nothing. Dropped when the run is
//!   discarded or undone.
//!
//! The key is `HKLM\SOFTWARE\VibeCopy\CommandLine`, made by the elevated command itself with a
//! protected DACL: Administrators and SYSTEM full control, nobody else anything (the run records
//! hold the journal keys, so not even reading is left to Users). An existing key is used only when
//! its owner is Administrators or SYSTEM and nobody else may write or read it (`sd_trusted`), else
//! every call fails (`store_untrusted`). At most `STORE_CAP` records, pruned by age by every elevated
//! command that writes. An unelevated command never touches it. A dev-hooks build keeps the same
//! records in its dev home (`DevStore`) and has no route to the registry's writes (tests/pe.rs).

use std::path::Path;

/// The records an elevated command keeps (`HklmStore`; `DevStore` in a dev-hooks build; a fake in
/// tests).
pub trait AdminStore: Send + Sync {
    /// Whether the store may be trusted: Ok when it is not there yet (the first `put` makes it
    /// admin-only) or is admin-only; Err(`store_untrusted`) otherwise.
    fn trusted(&self) -> Result<(), &'static str>;
    /// Writes one record.
    fn put(&self, name: &str, value: &str) -> Result<(), u32>;
    /// Reads one record.
    fn get(&self, name: &str) -> Option<String>;
    /// Reads one record and deletes it (a binding is used once). None: not there, or it could not
    /// be deleted (then it is not used either).
    fn take(&self, name: &str) -> Option<String>;
    /// The records' names (at most `STORE_CAP` + some: for the prune).
    fn names(&self) -> Vec<String>;
}

/// The store's key below HKLM.
pub const STORE_KEY: &str = r"SOFTWARE\VibeCopy\CommandLine";
/// The most records kept: past it the oldest go first (`prune`).
pub const STORE_CAP: usize = 500;
/// A record's text read from the store: at most this long.
const RECORD_CAP: usize = 512;

/// Why the store is not used.
pub const STORE_UNTRUSTED: &str = "store_untrusted";
/// An elevated apply of a plan no elevated plan bound (or whose file changed since).
pub const PLAN_UNBOUND: &str = "plan_unbound";
/// An elevated resume, discard or undo of a run no elevated apply recorded.
pub const NO_RECORD: &str = "no_record";

/// The elevated-shell rule applies: the token is elevated, or cannot be read (fail closed).
pub fn bound_shell(elevated: Option<bool>) -> bool {
    elevated != Some(false)
}

/// A plan's binding: its record's name.
pub fn plan_record(id: &str) -> String {
    format!("plan-{id}")
}

/// A run's record: its name.
pub fn run_record(id: &str) -> String {
    format!("run-{id}")
}

/// SHA-256 of bytes, 64 lowercase hex; None when Windows' hash is not there (never seen: then
/// nothing is bound and nothing bound is used).
pub fn sha_hex(bytes: &[u8]) -> Option<String> {
    crate::verify::sha256(bytes).ok().map(|d| crate::verify::hex(&d))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The time a record says (its last word), 0 when it says none.
fn record_ms(value: &str) -> i64 {
    value.split(' ').next_back().and_then(|x| x.parse::<i64>().ok()).unwrap_or(0)
}

/// A plan binding's text.
pub fn plan_binding(sha: &str, made_ms: i64) -> String {
    format!("{sha} {made_ms}")
}

/// The SHA-256 a plan binding names (None: no binding, or not in shape).
pub fn bound_sha(record: Option<String>) -> Option<String> {
    let r = record?;
    let mut w = r.split(' ');
    let sha = w.next()?;
    (is_hex64(sha) && w.next().is_some_and(|t| t.parse::<i64>().is_ok()) && w.next().is_none()).then(|| sha.to_string())
}

/// A run journal's key.
pub type MacKey = [u8; 32];

/// A fresh journal key from Windows' own generator (None: the generator failed; then no run starts).
pub fn new_key() -> Option<MacKey> {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    let mut k = [0u8; 32];
    // SAFETY: a buffer of the length given; the system's generator, no algorithm handle.
    let st = unsafe { BCryptGenRandom(std::ptr::null_mut(), k.as_mut_ptr(), k.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    (st >= 0).then_some(k)
}

/// HMAC-SHA256 of `data` under `key` (Windows' own, one call); None when it fails.
pub fn mac(key: &MacKey, data: &[u8]) -> Option<[u8; 32]> {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_HMAC_SHA256_ALG_HANDLE, BCryptHash};
    let mut out = [0u8; 32];
    let len = u32::try_from(data.len()).ok()?;
    // SAFETY: the key, the input and the output buffers with the lengths given.
    let st = unsafe { BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, key.as_ptr(), key.len() as u32, data.as_ptr(), len, out.as_mut_ptr(), out.len() as u32) };
    (st >= 0).then_some(out)
}

/// A run's record: the plan it was started from (its file's SHA-256), its journal key, the state
/// its last elevated command left it in (COPYE-N-2: an elevated command takes the run's state from
/// here, never from its head file), and when it was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunRecord {
    pub plan_sha: String,
    pub key: MacKey,
    pub state: String,
    pub made: i64,
}

/// The states a run's record may hold (`cw::RUN_STATES` but `interrupted`, which only history says).
const RECORD_STATES: &[&str] = &["running", "paused", "partial", "done", "discarded", "undone", "partly_undone"];

impl RunRecord {
    pub fn text(&self) -> String {
        let key: String = self.key.iter().map(|b| format!("{b:02x}")).collect();
        format!("{} {key} {} {}", self.plan_sha, self.state, self.made)
    }

    pub fn parse(t: &str) -> Option<RunRecord> {
        let mut w = t.split(' ');
        let (sha, key, state, made) = (w.next()?, w.next()?, w.next()?, w.next()?.parse::<i64>().ok()?);
        if w.next().is_some() || !is_hex64(sha) || !is_hex64(key) || !RECORD_STATES.contains(&state) {
            return None;
        }
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::from_str_radix(&key[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(RunRecord { plan_sha: sha.to_string(), key: k, state: state.to_string(), made })
    }
}

/// Two tags compared in constant time (COPYE-N-3): every byte looked at whatever the first
/// difference.
pub fn same_tag(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Every elevated command's prune (a store that is not admin-only is left alone): a plan binding
/// older than a plan lives (`plan_days`), a run record older than that and a day (its plan is gone
/// by then: such a run can no longer be resumed or undone), a record of no known kind; then past
/// `STORE_CAP` the oldest first.
pub fn prune(store: &dyn AdminStore, now_ms: i64, plan_days: u64) {
    if store.trusted().is_err() {
        return;
    }
    let day = 86_400_000i64;
    let plan_ms = plan_days as i64 * day;
    let mut aged: Vec<(i64, String)> = Vec::new();
    for name in store.names() {
        let Some(value) = store.get(&name) else { continue };
        let ms = record_ms(&value);
        let age = now_ms.saturating_sub(ms);
        let drop = if name.starts_with("plan-") {
            age > plan_ms || bound_sha(Some(value)).is_none()
        } else if name.starts_with("run-") {
            age > plan_ms + day || RunRecord::parse(&value).is_none()
        } else {
            true
        };
        if drop {
            let _ = store.take(&name);
        } else {
            aged.push((ms, name));
        }
    }
    if aged.len() > STORE_CAP {
        aged.sort();
        let extra = aged.len() - STORE_CAP;
        for (_, name) in aged.into_iter().take(extra) {
            let _ = store.take(&name);
        }
    }
}

// ---------- the real store: the registry key ----------

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// The real store (`AdminStore`): the registry key `STORE_KEY`, its values REG_SZ. Not in a
/// dev-hooks build's services (`DevStore`).
#[cfg_attr(feature = "dev-hooks", allow(dead_code))]
pub struct HklmStore;

/// An open registry key, closed when dropped.
struct Key(windows_sys::Win32::System::Registry::HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a key this module opened, closed once.
        unsafe { windows_sys::Win32::System::Registry::RegCloseKey(self.0) };
    }
}

impl Key {
    /// Its values' names (at most `STORE_CAP` + 64).
    fn value_names(&self) -> Vec<String> {
        use windows_sys::Win32::System::Registry::RegEnumValueW;
        let mut out = Vec::new();
        for i in 0..(STORE_CAP as u32 + 64) {
            let mut name = vec![0u16; 1024];
            let mut n = name.len() as u32;
            // SAFETY: a name buffer and its length; the data is not asked for.
            if unsafe { RegEnumValueW(self.0, i, name.as_mut_ptr(), &mut n, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(&name[..n as usize]));
        }
        out
    }

    /// A REG_SZ value's text (at most `RECORD_CAP` characters).
    fn text(&self, name: &str) -> Option<String> {
        use windows_sys::Win32::System::Registry::{RRF_RT_REG_SZ, RegGetValueW};
        let n = wide(name);
        let mut data = vec![0u16; RECORD_CAP + 2];
        let mut size = (data.len() * 2) as u32;
        // SAFETY: a REG_SZ into a buffer of `size` bytes.
        if unsafe { RegGetValueW(self.0, std::ptr::null(), n.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), data.as_mut_ptr().cast(), &mut size) } != 0 {
            return None;
        }
        let units = (size as usize / 2).saturating_sub(1).min(data.len());
        let t = String::from_utf16_lossy(&data[..units]);
        (t.chars().count() <= RECORD_CAP).then_some(t)
    }
}

/// A protected DACL for the store's key: Administrators and SYSTEM full control, nobody else; and
/// the descriptor that holds it (the buffers live as long as the value).
struct AdminOnly {
    _sids: Vec<[u64; 9]>,
    _acl: Vec<u64>,
    sd: Box<windows_sys::Win32::Security::SECURITY_DESCRIPTOR>,
}

fn admin_only() -> Option<AdminOnly> {
    use windows_sys::Win32::Security::{WinBuiltinAdministratorsSid, WinLocalSystemSid};
    use windows_sys::Win32::System::Registry::KEY_ALL_ACCESS;
    descriptor(&[(WinBuiltinAdministratorsSid, KEY_ALL_ACCESS), (WinLocalSystemSid, KEY_ALL_ACCESS)], WinBuiltinAdministratorsSid)
}

/// A protected, absolute descriptor in memory: these well-known SIDs allowed these rights (each
/// inherited by subkeys), and this owner.
fn descriptor(aces: &[(windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE, u32)], owner: windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE) -> Option<AdminOnly> {
    use windows_sys::Win32::Security::{ACL, ACL_REVISION, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE, CreateWellKnownSid, InitializeAcl, InitializeSecurityDescriptor, OBJECT_INHERIT_ACE, SE_DACL_PROTECTED, SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner};
    let mut sids = vec![[0u64; 9]; aces.len() + 1];
    for (sid, kind) in sids.iter_mut().zip(aces.iter().map(|a| a.0).chain([owner])) {
        let mut n = 72u32;
        // SAFETY: a 72-byte buffer (any well-known SID fits in 68).
        if unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut n) } == 0 {
            return None;
        }
    }
    let mut acl = vec![0u64; 128];
    let pacl = acl.as_mut_ptr() as *mut ACL;
    let inherit = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
    // SAFETY: a 1 KiB ACL buffer; one ACE per SID above.
    unsafe {
        if InitializeAcl(pacl, 1024, ACL_REVISION) == 0 {
            return None;
        }
        for (sid, rights) in sids.iter_mut().zip(aces.iter().map(|a| a.1)) {
            if AddAccessAllowedAceEx(pacl, ACL_REVISION, inherit, rights, sid.as_mut_ptr().cast()) == 0 {
                return None;
            }
        }
    }
    // SAFETY: plain data, initialised just below.
    let mut sd: Box<windows_sys::Win32::Security::SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
    let psd = (&mut *sd as *mut windows_sys::Win32::Security::SECURITY_DESCRIPTOR).cast();
    let owner_sid = sids.last_mut()?.as_mut_ptr().cast();
    // SAFETY: a descriptor in our memory with the DACL and owner above, protected from inheritance.
    unsafe {
        if InitializeSecurityDescriptor(psd, 1) == 0 || SetSecurityDescriptorDacl(psd, 1, pacl, 0) == 0 || SetSecurityDescriptorOwner(psd, owner_sid, 0) == 0 || SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0 {
            return None;
        }
    }
    Some(AdminOnly { _sids: sids, _acl: acl, sd })
}

/// TrustedInstaller's SID (`S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`) as
/// its bytes.
fn trusted_installer() -> Vec<u8> {
    let mut b = vec![1u8, 6, 0, 0, 0, 0, 0, 5];
    for sub in [80u32, 956_008_885, 3_418_522_649, 1_831_038_044, 1_853_292_631, 2_271_478_464] {
        b.extend(sub.to_le_bytes());
    }
    b
}

/// Rights that let a holder change a key or its values: set and create, link, delete, change its
/// DACL or owner, and the generic write and all.
const KEY_WRITE_BITS: u32 = 0x2 | 0x4 | 0x20 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x4000_0000 | 0x1000_0000;
/// Rights that let a holder read the values (the journal keys): query, and the generic read,
/// execute (KEY_EXECUTE is KEY_READ for a key) and all (COPYE-N-4; generic all and write are
/// write rights too).
const KEY_READ_BITS: u32 = 0x1 | 0x8000_0000 | 0x2000_0000 | 0x1000_0000;

/// A security descriptor the store may trust: its owner is Administrators or SYSTEM, it has a DACL,
/// and every allow ACE that grants any write or value-read right names Administrators, SYSTEM or
/// TrustedInstaller (deny ACEs change nothing; any other kind of ACE is not understood here:
/// refused).
///
/// # Safety
/// `psd` points at a valid security descriptor.
unsafe fn sd_trusted(psd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR) -> bool {
    use windows_sys::Win32::Security::{ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, GetAce, GetLengthSid, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, IsWellKnownSid, PSID, WinBuiltinAdministratorsSid, WinLocalSystemSid};
    // SAFETY: SIDs inside the caller's descriptor.
    let admin_or_system = |sid: PSID| unsafe { IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 || IsWellKnownSid(sid, WinLocalSystemSid) != 0 };
    let ti = trusted_installer();
    // SAFETY: a SID inside the caller's descriptor, read for its own length.
    let is_ti = |sid: PSID| unsafe { GetLengthSid(sid) as usize == ti.len() && std::slice::from_raw_parts(sid as *const u8, ti.len()) == ti.as_slice() };
    let (mut owner, mut defaulted): (PSID, i32) = (std::ptr::null_mut(), 0);
    // SAFETY: per the caller; out pointers into the descriptor.
    unsafe {
        if GetSecurityDescriptorOwner(psd, &mut owner, &mut defaulted) == 0 || owner.is_null() || !admin_or_system(owner) {
            return false;
        }
        let (mut present, mut dacl): (i32, *mut ACL) = (0, std::ptr::null_mut());
        if GetSecurityDescriptorDacl(psd, &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 || dacl.is_null() {
            return false; // no DACL: anyone may write
        }
        for i in 0..u32::from((*dacl).AceCount) {
            let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
            if GetAce(dacl, i, &mut ace) == 0 || ace.is_null() {
                return false;
            }
            match (*(ace as *const ACE_HEADER)).AceType {
                0 => {
                    let a = ace as *const ACCESS_ALLOWED_ACE;
                    let sid = std::ptr::addr_of!((*a).SidStart) as PSID;
                    if (*a).Mask & (KEY_WRITE_BITS | KEY_READ_BITS) != 0 && !admin_or_system(sid) && !is_ti(sid) {
                        return false;
                    }
                }
                1 => {}
                _ => return false,
            }
        }
    }
    true
}

/// Whether an open key may be trusted (`sd_trusted` on its owner and DACL, read by its handle).
fn key_trusted(hk: windows_sys::Win32::System::Registry::HKEY) -> bool {
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
    use windows_sys::Win32::System::Registry::RegGetKeySecurity;
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut need = 0u32;
    // SAFETY: a size query on our key.
    unsafe { RegGetKeySecurity(hk, info, std::ptr::null_mut(), &mut need) };
    if need == 0 || need > 64 * 1024 {
        return false;
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    // SAFETY: an 8-aligned buffer of `need` bytes or more.
    if unsafe { RegGetKeySecurity(hk, info, buf.as_mut_ptr().cast(), &mut need) } != 0 {
        return false;
    }
    // SAFETY: the descriptor Windows wrote into our buffer.
    unsafe { sd_trusted(buf.as_mut_ptr().cast()) }
}

/// The store's key opened (with `access` beside reading) and trusted, or why not: None when it is
/// not there, Err when it is there and not admin-only (or cannot be opened).
fn store_key(access: u32) -> Result<Option<Key>, &'static str> {
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, RegOpenKeyExW};
    let mut hk = std::ptr::null_mut();
    let path = wide(STORE_KEY);
    // SAFETY: an open of the store's key; closed by `Key`.
    match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ | access, &mut hk) } {
        0 => {
            let key = Key(hk);
            if key_trusted(key.0) { Ok(Some(key)) } else { Err(STORE_UNTRUSTED) }
        }
        ERROR_FILE_NOT_FOUND => Ok(None),
        _ => Err(STORE_UNTRUSTED),
    }
}

impl AdminStore for HklmStore {
    fn trusted(&self) -> Result<(), &'static str> {
        store_key(0).map(|_| ())
    }

    fn put(&self, name: &str, value: &str) -> Result<(), u32> {
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCreateKeyExW, RegSetValueExW};
        let sec = admin_only().ok_or(windows_sys::Win32::Foundation::ERROR_INVALID_SECURITY_DESCR)?;
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: (&*sec.sd as *const windows_sys::Win32::Security::SECURITY_DESCRIPTOR) as *mut _, bInheritHandle: 0 };
        let path = wide(STORE_KEY);
        let mut hk = std::ptr::null_mut();
        let mut disposition = 0u32;
        // SAFETY: a NUL-terminated path, the attributes above; the key is closed by `Key`.
        let r = unsafe { RegCreateKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_READ | KEY_SET_VALUE, &sa, &mut hk, &mut disposition) };
        if r != 0 {
            return Err(r);
        }
        let key = Key(hk);
        // The DACL above is applied only to a key made now: one that was there is written only
        // when it is admin-only (`sd_trusted`), and a new one is checked the same way.
        if !key_trusted(key.0) {
            return Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED);
        }
        let n = wide(name);
        let v = wide(value);
        // SAFETY: a NUL-terminated name and a REG_SZ of the given byte length on our key.
        let r = unsafe { RegSetValueExW(key.0, n.as_ptr(), 0, REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32) };
        if r == 0 { Ok(()) } else { Err(r) }
    }

    fn get(&self, name: &str) -> Option<String> {
        store_key(0).ok().flatten()?.text(name)
    }

    fn take(&self, name: &str) -> Option<String> {
        use windows_sys::Win32::System::Registry::{KEY_SET_VALUE, RegDeleteValueW};
        let key = store_key(KEY_SET_VALUE).ok().flatten()?;
        let value = key.text(name)?;
        let n = wide(name);
        // SAFETY: a NUL-terminated value name on our key.
        (unsafe { RegDeleteValueW(key.0, n.as_ptr()) } == 0).then_some(value)
    }

    fn names(&self) -> Vec<String> {
        store_key(0).ok().flatten().map(|k| k.value_names()).unwrap_or_default()
    }
}

// ---------- a dev-hooks build's store: its dev home ----------

/// A dev-hooks build's store (live checks only, never shipped): the same records in a file of the
/// dev home's own data folder, through the guard's own-folder writer. No dev exe has a route to
/// the real key (tests/pe.rs: its import table holds none of the registry's writes).
#[cfg(feature = "dev-hooks")]
pub struct DevStore(pub std::path::PathBuf);

#[cfg(feature = "dev-hooks")]
impl DevStore {
    const FILE: &'static str = "dev-admin-store.json";

    fn read(&self) -> std::collections::BTreeMap<String, String> {
        crate::cli_guard::own_folder(&self.0, &[], false).ok().and_then(|f| f.read_capped(Self::FILE, 1 << 20).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn write(&self, m: &std::collections::BTreeMap<String, String>) -> Result<(), u32> {
        let body = serde_json::to_vec_pretty(m).map_err(|_| windows_sys::Win32::Foundation::ERROR_INVALID_DATA)?;
        let f = crate::cli_guard::own_folder(&self.0, &[], true).map_err(|_| windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)?;
        f.write(Self::FILE, &body, true).map_err(|_| windows_sys::Win32::Foundation::ERROR_WRITE_FAULT)
    }
}

#[cfg(feature = "dev-hooks")]
impl AdminStore for DevStore {
    fn trusted(&self) -> Result<(), &'static str> {
        Ok(())
    }
    fn put(&self, name: &str, value: &str) -> Result<(), u32> {
        let mut m = self.read();
        m.insert(name.into(), value.into());
        self.write(&m)
    }
    fn get(&self, name: &str) -> Option<String> {
        self.read().get(name).cloned()
    }
    fn take(&self, name: &str) -> Option<String> {
        let mut m = self.read();
        let v = m.remove(name)?;
        self.write(&m).ok().map(|_| v)
    }
    fn names(&self) -> Vec<String> {
        self.read().into_keys().collect()
    }
}

/// The store a build uses: the real key, or a dev-hooks build's dev home (`DevStore`, in its local
/// data folder).
pub fn real_store(local_data: &Path) -> Box<dyn AdminStore> {
    #[cfg(feature = "dev-hooks")]
    {
        Box::new(DevStore(local_data.to_path_buf()))
    }
    #[cfg(not(feature = "dev-hooks"))]
    {
        let _ = local_data;
        Box::new(HklmStore)
    }
}
