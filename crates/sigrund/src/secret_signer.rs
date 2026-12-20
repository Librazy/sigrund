//! Secret-memory SSH passphrase unlock caching and signing.
//!
//! When a signer opts in via `passphrase_cache_ttl_secs > 0`:
//! - Primary backend (`ssh-ed25519`): `memfd_secret(2)` holds both the cached
//!   32-byte Ed25519 seed (`PROT_NONE` while idle) and the execution stack +
//!   scratch buffers for TTY passphrase reads, `bcrypt_pbkdf`, cipher
//!   decryption, and Ed25519 `PROTOCOL.sshsig` computation. While interactive
//!   keystrokes still traverse the kernel `n_tty` line-discipline buffer prior
//!   to `read(2)`, no plaintext passphrase or key material ever enters the
//!   userspace global heap, normal thread stack, swap, core dumps,
//!   `/proc/[pid]/mem`, or kernel direct map once read into the secret arena.
//! - Fallback backend (`memfd_secret` unavailable): transient compute runs in
//!   an ephemeral `MADV_DONTDUMP` (+ best-effort `mlock`) arena with its own
//!   stack, immediately zeroized and unmapped, while only the unlocked 32-byte
//!   Ed25519 seed is cached in `KEY_SPEC_PROCESS_KEYRING` with `KEY_POS_ALL`
//!   permissions and kernel `KEYCTL_SET_TIMEOUT`.
//! - Hardware keys (`sk-ssh-ed25519`): the `openssh-key-v1` file encryption is
//!   decrypted once in secret memory to unwrap the non-secret FIDO2 key handle
//!   into a sealed `0o400` `memfd`, while `/usr/bin/ssh-keygen` still enforces
//!   hardware touch/PIN on the verified controlling terminal per signature.
mod blowfish;

use crate::transport::invalid;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use blowfish::BcryptScratch;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha512};
use sigrund_core::{
    config::SignerConfig,
    crypto::{WARRANT_PAYLOAD_TYPE, pae, verify_ssh_signature},
};
use ssh_cipher::{Cipher, Tag};
use ssh_key::{
    Algorithm, HashAlg, Kdf, PrivateKey, PublicKey, Signature, SshSig,
    encoding::{Decode, Encode},
};
use std::{
    fs::File,
    io::{self, Write},
    os::fd::{AsRawFd, OwnedFd},
    ptr::NonNull,
    sync::atomic::{Ordering, compiler_fence},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const MIN_PAGE_BYTES: usize = 4096;
const MIN_STACK_BYTES: usize = 64 * 1024;

const MAX_PASSPHRASE_BYTES: usize = 1024;
const MAX_SALT_BYTES: usize = 256;
const MAX_BCRYPT_ROUNDS: u32 = 4096;
const MAX_CIPHERTEXT_BYTES: usize = 16 * 1024;
const MAX_PASSPHRASE_ATTEMPTS: usize = 3;
const SSHSIG_SIGNED_DATA_LEN: usize = 109;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_MEMFD_SECRET: libc::c_long = 447;

const KEY_SPEC_PROCESS_KEYRING: libc::c_long = -2;
const KEYCTL_REVOKE: libc::c_long = 3;
const KEYCTL_SETPERM: libc::c_long = 5;
const KEYCTL_UNLINK: libc::c_long = 9;
const KEYCTL_READ: libc::c_long = 11;
const KEYCTL_SET_TIMEOUT: libc::c_long = 15;
const KEY_POS_ALL: libc::c_ulong = 0x3f00_0000;

/// Mark the running UID-0 approver process non-dumpable and disable core files.
pub(crate) fn harden_process() -> io::Result<()> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe {
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[inline(never)]
pub(crate) fn volatile_zero(bytes: &mut [u8]) {
    for slot in bytes {
        // SAFETY: `slot` is a valid mutable reference to an initialized byte.
        unsafe { core::ptr::write_volatile(slot, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BackendPolicy {
    Auto,
    #[cfg(test)]
    ForceKeyring,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ActiveBackend {
    MemfdSecret,
    KernelKeyring,
    SkKeyHandleMemfd,
}

pub(crate) enum EncryptedState {
    NotEncrypted,
    Parsed(Box<EncryptedIdentity>),
    Unsupported(String),
}

/// Non-secret ciphertext and KDF metadata parsed from an encrypted OpenSSH key.
pub(crate) struct EncryptedIdentity {
    cipher: Cipher,
    salt: Vec<u8>,
    rounds: u32,
    public_key: PublicKey,
    raw_public_key: Vec<u8>,
    ciphertext: Vec<u8>,
    auth_tag: Option<Tag>,
}

impl EncryptedIdentity {
    pub(crate) fn classify_openssh(pem_bytes: &[u8], parsed: &PrivateKey) -> EncryptedState {
        match Self::from_openssh(pem_bytes, parsed) {
            Ok(None) => EncryptedState::NotEncrypted,
            Ok(Some(identity)) => EncryptedState::Parsed(Box::new(identity)),
            Err(err) => EncryptedState::Unsupported(err.to_string()),
        }
    }

    pub(crate) fn from_openssh(pem_bytes: &[u8], parsed: &PrivateKey) -> io::Result<Option<Self>> {
        if !parsed.is_encrypted() {
            return Ok(None);
        }
        let text =
            std::str::from_utf8(pem_bytes).map_err(|_| invalid("SSH identity is not UTF-8"))?;
        let body = extract_openssh_pem_body(text)?;
        let mut blob = STANDARD
            .decode(body)
            .map_err(|_| invalid("invalid encrypted SSH identity base64"))?;
        let result = Self::parse_binary(&blob, parsed);
        volatile_zero(&mut blob);
        result.map(Some)
    }

    fn parse_binary(blob: &[u8], parsed: &PrivateKey) -> io::Result<Self> {
        const MAGIC: &[u8] = b"openssh-key-v1\0";
        let mut r = SliceReader(blob);
        let magic = r
            .read_exact(MAGIC.len())
            .ok_or_else(|| invalid("truncated SSH identity header"))?;
        if magic != MAGIC {
            return Err(invalid("unsupported SSH private key magic"));
        }
        let cipher_name = r
            .read_str()
            .ok_or_else(|| invalid("invalid SSH cipher name"))?;
        let cipher = Cipher::new(cipher_name).map_err(|_| invalid("unsupported SSH cipher"))?;
        if cipher.is_none() || cipher != parsed.cipher() {
            return Err(invalid("inconsistent SSH cipher header"));
        }
        let kdf_name = r
            .read_str()
            .ok_or_else(|| invalid("invalid SSH KDF name"))?;
        let kdf_opts = r
            .read_prefixed()
            .ok_or_else(|| invalid("invalid SSH KDF options"))?;
        if kdf_name != "bcrypt" {
            return Err(invalid("unsupported SSH KDF algorithm"));
        }
        let mut opts_reader = SliceReader(kdf_opts);
        let salt = opts_reader
            .read_prefixed()
            .ok_or_else(|| invalid("invalid SSH bcrypt salt"))?;
        let rounds = opts_reader
            .read_u32()
            .ok_or_else(|| invalid("invalid SSH bcrypt rounds"))?;
        if !opts_reader.is_empty()
            || salt.is_empty()
            || salt.len() > MAX_SALT_BYTES
            || rounds == 0
            || rounds > MAX_BCRYPT_ROUNDS
        {
            return Err(invalid("SSH bcrypt parameters out of bounds"));
        }
        if let Kdf::Bcrypt {
            salt: expected_salt,
            rounds: expected_rounds,
        } = parsed.kdf()
        {
            if salt != expected_salt.as_slice() || rounds != *expected_rounds {
                return Err(invalid("inconsistent SSH KDF parameters"));
            }
        } else {
            return Err(invalid("expected bcrypt SSH KDF"));
        }
        let nkeys = r
            .read_u32()
            .ok_or_else(|| invalid("invalid SSH key count"))?;
        if nkeys != 1 {
            return Err(invalid("SSH identity must contain exactly one key"));
        }
        let raw_public_key = r
            .read_prefixed()
            .ok_or_else(|| invalid("invalid SSH public key section"))?;
        let mut pub_slice = raw_public_key;
        let decoded_pub = ssh_key::public::KeyData::decode(&mut pub_slice)
            .map_err(|_| invalid("malformed SSH public key data"))?;
        if !pub_slice.is_empty() || &decoded_pub != parsed.public_key().key_data() {
            return Err(invalid("SSH public key mismatch"));
        }
        let ciphertext = r
            .read_prefixed()
            .ok_or_else(|| invalid("invalid SSH ciphertext section"))?;
        let block_size = cipher.block_size();
        if ciphertext.is_empty()
            || ciphertext.len() > MAX_CIPHERTEXT_BYTES
            || ciphertext.len() % block_size != 0
        {
            return Err(invalid("SSH ciphertext size out of bounds"));
        }
        let auth_tag = if cipher.has_tag() {
            let tag_bytes = r
                .read_exact(16)
                .ok_or_else(|| invalid("missing SSH AEAD authentication tag"))?;
            let mut tag = Tag::default();
            tag.copy_from_slice(tag_bytes);
            Some(tag)
        } else {
            None
        };
        if !r.is_empty() {
            return Err(invalid("trailing data in SSH private key"));
        }
        Ok(Self {
            cipher,
            salt: salt.to_vec(),
            rounds,
            public_key: parsed.public_key().clone(),
            raw_public_key: raw_public_key.to_vec(),
            ciphertext: ciphertext.to_vec(),
            auth_tag,
        })
    }
}

fn extract_openssh_pem_body(text: &str) -> io::Result<String> {
    const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const END: &str = "-----END OPENSSH PRIVATE KEY-----";
    let trimmed = text.trim();
    let rest = trimmed
        .strip_prefix(BEGIN)
        .and_then(|s| s.strip_suffix(END))
        .ok_or_else(|| invalid("expected OpenSSH private key PEM armor"))?;
    let mut compact = String::with_capacity(rest.len());
    for ch in rest.chars() {
        if !matches!(ch, ' ' | '\t' | '\r' | '\n') {
            compact.push(ch);
        }
    }
    Ok(compact)
}

struct SliceReader<'a>(&'a [u8]);

impl<'a> SliceReader<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn remaining(&self) -> &'a [u8] {
        self.0
    }

    fn read_exact(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.0.len() < len {
            return None;
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Some(head)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let bytes = self.read_exact(4)?;
        Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_prefixed(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.read_u32()?).ok()?;
        self.read_exact(len)
    }

    fn read_str(&mut self) -> Option<&'a str> {
        core::str::from_utf8(self.read_prefixed()?).ok()
    }
}

#[repr(C)]
struct SecretWorkspace {
    cached_seed: [u8; 32],
    expected_public: [u8; 32],
    seed_ready: u8,
    read_byte: u8,
    has_auth_tag: u8,
    cipher_name_len: u8,
    cipher_name: [u8; 32],
    auth_tag: [u8; 16],
    rounds: u32,
    passphrase_len: usize,
    passphrase: [u8; MAX_PASSPHRASE_BYTES],
    salt_len: usize,
    salt: [u8; MAX_SALT_BYTES],
    bcrypt: BcryptScratch,
    buf_len: usize,
    buf: [u8; MAX_CIPHERTEXT_BYTES],
    signed_data: [u8; SSHSIG_SIGNED_DATA_LEN],
    signature_out: [u8; 64],
}

const _: () = assert!(core::mem::align_of::<SecretWorkspace>() <= MIN_PAGE_BYTES);

impl SecretWorkspace {
    fn set_cipher(&mut self, cipher: Cipher, tag: Option<Tag>) {
        let name = cipher.as_str().as_bytes();
        self.cipher_name[..name.len()].copy_from_slice(name);
        self.cipher_name_len = name.len() as u8;
        if let Some(tag) = tag {
            self.has_auth_tag = 1;
            self.auth_tag.copy_from_slice(&tag);
        } else {
            self.has_auth_tag = 0;
            self.auth_tag.fill(0);
        }
    }

    fn decode_cipher(&self) -> Result<(Cipher, Option<Tag>), ()> {
        let len = usize::from(self.cipher_name_len);
        if len == 0 || len > self.cipher_name.len() {
            return Err(());
        }
        let name = core::str::from_utf8(&self.cipher_name[..len]).map_err(|_| ())?;
        let cipher = Cipher::new(name).map_err(|_| ())?;
        let tag = if self.has_auth_tag != 0 {
            let mut t = Tag::default();
            t.copy_from_slice(&self.auth_tag);
            Some(t)
        } else {
            None
        };
        Ok((cipher, tag))
    }

    fn wipe_transient(&mut self) {
        // SAFETY: All fields belong to this initialized page-mapped POD struct.
        unsafe {
            core::ptr::write_volatile(&raw mut self.read_byte, 0);
            core::ptr::write_volatile(&raw mut self.has_auth_tag, 0);
            core::ptr::write_volatile(&raw mut self.cipher_name_len, 0);
            core::ptr::write_volatile(&raw mut self.rounds, 0);
            core::ptr::write_volatile(&raw mut self.passphrase_len, 0);
            core::ptr::write_volatile(&raw mut self.salt_len, 0);
            core::ptr::write_volatile(&raw mut self.buf_len, 0);
        }
        volatile_zero(&mut self.cipher_name);
        volatile_zero(&mut self.auth_tag);
        volatile_zero(&mut self.passphrase);
        volatile_zero(&mut self.salt);
        let bcrypt_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                (&raw mut self.bcrypt).cast::<u8>(),
                core::mem::size_of::<BcryptScratch>(),
            )
        };
        volatile_zero(bcrypt_bytes);
        volatile_zero(&mut self.buf);
        volatile_zero(&mut self.signed_data);
    }
}

#[derive(Clone, Copy, Debug)]
struct ArenaGeometry {
    guard_bytes: usize,
    stack_bytes: usize,
    arena_bytes: usize,
    total_map_bytes: usize,
}

fn align_up(value: usize, align: usize) -> io::Result<usize> {
    debug_assert!(align.is_power_of_two());
    let rem = value & (align - 1);
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or_else(|| io::Error::other("secret arena size overflow"))
    }
}

impl ArenaGeometry {
    fn detect() -> io::Result<Self> {
        let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if raw <= 0 {
            return Err(io::Error::last_os_error());
        }
        let page_size =
            usize::try_from(raw).map_err(|_| io::Error::other("invalid system page size"))?;
        if page_size < MIN_PAGE_BYTES || !page_size.is_power_of_two() {
            return Err(io::Error::other("unsupported system page size"));
        }
        Self::for_page_size(page_size)
    }

    fn for_page_size(page_size: usize) -> io::Result<Self> {
        if page_size < MIN_PAGE_BYTES
            || page_size < core::mem::align_of::<SecretWorkspace>()
            || !page_size.is_power_of_two()
        {
            return Err(io::Error::other("invalid arena page alignment"));
        }
        let guard_bytes = page_size;
        let stack_bytes = align_up(MIN_STACK_BYTES, page_size)?;
        let workspace_bytes = align_up(core::mem::size_of::<SecretWorkspace>(), page_size)?;
        let arena_bytes = stack_bytes
            .checked_add(workspace_bytes)
            .ok_or_else(|| io::Error::other("secret arena size overflow"))?;
        let total_map_bytes = guard_bytes
            .checked_add(arena_bytes)
            .ok_or_else(|| io::Error::other("secret arena mapping overflow"))?;
        Ok(Self {
            guard_bytes,
            stack_bytes,
            arena_bytes,
            total_map_bytes,
        })
    }
}

struct SecretArena {
    base: NonNull<u8>,
    geometry: ArenaGeometry,
    memfd_secret: bool,
    protected: bool,
}

impl SecretArena {
    fn new_memfd_secret() -> io::Result<Self> {
        Self::new_memfd_secret_with_geometry(ArenaGeometry::detect()?)
    }

    fn new_memfd_secret_with_geometry(geometry: ArenaGeometry) -> io::Result<Self> {
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = geometry;
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            // Open /dev/zero up front so descriptor exhaustion cannot leak an
            // already-established secret mapping later during page prefaulting.
            let zero = File::open("/dev/zero")?;
            let arena_len = libc::off_t::try_from(geometry.arena_bytes)
                .map_err(|_| io::Error::other("secret arena size overflows off_t"))?;
            let raw_fd =
                unsafe { libc::syscall(SYS_MEMFD_SECRET, libc::O_CLOEXEC as libc::c_ulong) };
            if raw_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let raw_fd = libc::c_int::try_from(raw_fd)
                .map_err(|_| io::Error::other("memfd_secret descriptor out of range"))?;
            let fd: OwnedFd = unsafe { std::os::fd::FromRawFd::from_raw_fd(raw_fd) };
            if unsafe { libc::ftruncate(fd.as_raw_fd(), arena_len) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let reserved = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    geometry.total_map_bytes,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if reserved == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            let base = NonNull::new(reserved.cast::<u8>())
                .ok_or_else(|| io::Error::other("null mmap base"))?;
            let arena_ptr = unsafe { base.as_ptr().add(geometry.guard_bytes) };
            let mapped = unsafe {
                libc::mmap(
                    arena_ptr.cast(),
                    geometry.arena_bytes,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_FIXED,
                    fd.as_raw_fd(),
                    0,
                )
            };
            drop(fd);
            if mapped == libc::MAP_FAILED {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::munmap(base.as_ptr().cast(), geometry.total_map_bytes);
                }
                return Err(err);
            }
            // Prefault every secretmem page through copy_to_user so an
            // RLIMIT_MEMLOCK fault failure returns EFAULT instead of SIGBUS.
            let mut filled = 0usize;
            while filled < geometry.arena_bytes {
                let n = unsafe {
                    libc::read(
                        zero.as_raw_fd(),
                        arena_ptr.add(filled).cast(),
                        geometry.arena_bytes - filled,
                    )
                };
                if n <= 0 {
                    let err = if n == 0 {
                        io::Error::from(io::ErrorKind::UnexpectedEof)
                    } else {
                        io::Error::last_os_error()
                    };
                    unsafe {
                        libc::munmap(base.as_ptr().cast(), geometry.total_map_bytes);
                    }
                    return Err(err);
                }
                filled += n as usize;
            }
            let mut arena = Self {
                base,
                geometry,
                memfd_secret: true,
                protected: false,
            };
            arena.protect()?;
            Ok(arena)
        }
    }

    fn new_ephemeral_fallback() -> io::Result<Self> {
        Self::new_ephemeral_fallback_with_geometry(ArenaGeometry::detect()?)
    }

    fn new_ephemeral_fallback_with_geometry(geometry: ArenaGeometry) -> io::Result<Self> {
        let reserved = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                geometry.total_map_bytes,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if reserved == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base =
            NonNull::new(reserved.cast::<u8>()).ok_or_else(|| io::Error::other("null mmap"))?;
        let arena_ptr = unsafe { base.as_ptr().add(geometry.guard_bytes) };
        let mapped = unsafe {
            libc::mmap(
                arena_ptr.cast(),
                geometry.arena_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            unsafe {
                libc::munmap(base.as_ptr().cast(), geometry.total_map_bytes);
            }
            return Err(err);
        }
        if unsafe { libc::madvise(arena_ptr.cast(), geometry.arena_bytes, libc::MADV_DONTDUMP) }
            != 0
        {
            let err = io::Error::last_os_error();
            unsafe {
                libc::munmap(base.as_ptr().cast(), geometry.total_map_bytes);
            }
            return Err(err);
        }
        // Best-effort mlock so memlock-constrained environments that triggered
        // the fallback can still execute transient non-dumpable signing.
        let _ = unsafe { libc::mlock(arena_ptr.cast(), geometry.arena_bytes) };
        Ok(Self {
            base,
            geometry,
            memfd_secret: false,
            protected: false,
        })
    }

    fn arena_ptr(&self) -> *mut u8 {
        unsafe { self.base.as_ptr().add(self.geometry.guard_bytes) }
    }

    fn stack_slice_mut(&mut self) -> &mut [u8] {
        debug_assert!(!self.protected);
        unsafe { core::slice::from_raw_parts_mut(self.arena_ptr(), self.geometry.stack_bytes) }
    }

    fn stack_top(&self) -> *mut u8 {
        unsafe { self.arena_ptr().add(self.geometry.stack_bytes) }
    }

    fn workspace_ptr(&self) -> *mut SecretWorkspace {
        unsafe {
            self.arena_ptr()
                .add(self.geometry.stack_bytes)
                .cast::<SecretWorkspace>()
        }
    }

    fn protect(&mut self) -> io::Result<()> {
        if self.memfd_secret && !self.protected {
            if unsafe {
                libc::mprotect(
                    self.arena_ptr().cast(),
                    self.geometry.arena_bytes,
                    libc::PROT_NONE,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            self.protected = true;
        }
        Ok(())
    }

    fn unprotect(&mut self) -> io::Result<()> {
        if self.protected {
            if unsafe {
                libc::mprotect(
                    self.arena_ptr().cast(),
                    self.geometry.arena_bytes,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            self.protected = false;
        }
        Ok(())
    }

    fn with_open<T>(
        &mut self,
        f: impl FnOnce(&mut SecretWorkspace, *mut u8) -> io::Result<T>,
    ) -> io::Result<T> {
        self.unprotect()?;
        let stack_top = self.stack_top();
        let ws_ptr = self.workspace_ptr();
        // SAFETY: `ws_ptr` is page-aligned, zero-initialized, and exclusively borrowed via `&mut self`.
        let result = f(unsafe { &mut *ws_ptr }, stack_top);
        unsafe { &mut *ws_ptr }.wipe_transient();
        volatile_zero(self.stack_slice_mut());
        let protect_res = self.protect();
        result.and_then(|val| protect_res.map(|()| val))
    }
}

impl Drop for SecretArena {
    fn drop(&mut self) {
        if self.unprotect().is_ok() {
            let all = unsafe {
                core::slice::from_raw_parts_mut(self.arena_ptr(), self.geometry.arena_bytes)
            };
            volatile_zero(all);
        }
        unsafe {
            libc::munmap(self.base.as_ptr().cast(), self.geometry.total_map_bytes);
        }
    }
}

/// Switch the CPU stack pointer onto `[stack_top - stack_bytes .. stack_top]`
/// inside the secret arena for the duration of a syscall-free `extern "C"` call.
#[inline(never)]
unsafe fn run_on_secret_stack(
    ctx: *mut libc::c_void,
    func: unsafe extern "C" fn(*mut libc::c_void) -> i32,
    stack_top: *mut u8,
) -> i32 {
    #[cfg(target_arch = "x86_64")]
    {
        let status: i32;
        let aligned = stack_top.addr() & !15usize;
        // SAFETY: `aligned` points to the top of a >= 64 KiB writable stack
        // with a PROT_NONE guard page below it. Pin `aligned` to `rdx` so LLVM
        // never assigns `r10` before `mov r10, rsp`. `func` is `extern "C"` and
        // cannot unwind.
        unsafe {
            core::arch::asm!(
                "mov r10, rsp",
                "mov rsp, rdx",
                "push r10",
                "sub rsp, 8",
                "call rsi",
                "add rsp, 8",
                "pop rsp",
                "xor ecx, ecx",
                "xor edx, edx",
                "xor esi, esi",
                "xor edi, edi",
                "xor r8d, r8d",
                "xor r9d, r9d",
                "xor r10d, r10d",
                "xor r11d, r11d",
                "pxor xmm0, xmm0",
                "pxor xmm1, xmm1",
                "pxor xmm2, xmm2",
                "pxor xmm3, xmm3",
                "pxor xmm4, xmm4",
                "pxor xmm5, xmm5",
                "pxor xmm6, xmm6",
                "pxor xmm7, xmm7",
                "pxor xmm8, xmm8",
                "pxor xmm9, xmm9",
                "pxor xmm10, xmm10",
                "pxor xmm11, xmm11",
                "pxor xmm12, xmm12",
                "pxor xmm13, xmm13",
                "pxor xmm14, xmm14",
                "pxor xmm15, xmm15",
                in("rdi") ctx,
                in("rsi") func,
                in("rdx") aligned,
                lateout("eax") status,
                clobber_abi("C"),
            );
        }
        status
    }
    #[cfg(target_arch = "aarch64")]
    {
        let status: i32;
        let aligned = stack_top.addr() & !15usize;
        // SAFETY: AAPCS64 requires 16-byte SP alignment at all SP memory
        // accesses. On return, scrub all caller-saved GPRs, NZCV flags, and
        // caller-saved SIMD state (`v0..v7`, `v16..v31`, and upper 64 bits
        // `v8.d[1]..v15.d[1]` while preserving callee-saved `d8..d15`).
        unsafe {
            core::arch::asm!(
                "mov x9, sp",
                "mov sp, x2",
                "stp x9, x29, [sp, #-16]!",
                "blr x1",
                "ldp x9, x29, [sp], #16",
                "mov sp, x9",
                "uxtw x0, w0",
                "mov x1, xzr",
                "mov x2, xzr",
                "mov x3, xzr",
                "mov x4, xzr",
                "mov x5, xzr",
                "mov x6, xzr",
                "mov x7, xzr",
                "mov x8, xzr",
                "mov x9, xzr",
                "mov x10, xzr",
                "mov x11, xzr",
                "mov x12, xzr",
                "mov x13, xzr",
                "mov x14, xzr",
                "mov x15, xzr",
                "mov x16, xzr",
                "mov x17, xzr",
                "msr nzcv, xzr",
                "movi v0.2d, #0",
                "movi v1.2d, #0",
                "movi v2.2d, #0",
                "movi v3.2d, #0",
                "movi v4.2d, #0",
                "movi v5.2d, #0",
                "movi v6.2d, #0",
                "movi v7.2d, #0",
                "ins v8.d[1], xzr",
                "ins v9.d[1], xzr",
                "ins v10.d[1], xzr",
                "ins v11.d[1], xzr",
                "ins v12.d[1], xzr",
                "ins v13.d[1], xzr",
                "ins v14.d[1], xzr",
                "ins v15.d[1], xzr",
                "movi v16.2d, #0",
                "movi v17.2d, #0",
                "movi v18.2d, #0",
                "movi v19.2d, #0",
                "movi v20.2d, #0",
                "movi v21.2d, #0",
                "movi v22.2d, #0",
                "movi v23.2d, #0",
                "movi v24.2d, #0",
                "movi v25.2d, #0",
                "movi v26.2d, #0",
                "movi v27.2d, #0",
                "movi v28.2d, #0",
                "movi v29.2d, #0",
                "movi v30.2d, #0",
                "movi v31.2d, #0",
                in("x0") ctx,
                in("x1") func,
                in("x2") aligned,
                lateout("w0") status,
                clobber_abi("C"),
            );
        }
        status
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = stack_top;
        unsafe { func(ctx) }
    }
}

unsafe extern "C" fn decrypt_ed25519_on_stack(raw: *mut libc::c_void) -> i32 {
    let ws = unsafe { &mut *raw.cast::<SecretWorkspace>() };
    let Ok((cipher, auth_tag)) = ws.decode_cipher() else {
        return -1;
    };
    let Ok((key_len, iv_len)) = ws.bcrypt.derive_key_and_iv(
        cipher,
        &ws.passphrase[..ws.passphrase_len],
        &ws.salt[..ws.salt_len],
        ws.rounds,
    ) else {
        return -1;
    };
    if cipher
        .decrypt(
            &ws.bcrypt.okm[..key_len],
            &ws.bcrypt.iv[..iv_len],
            &mut ws.buf[..ws.buf_len],
            auth_tag,
        )
        .is_err()
    {
        return -1;
    }
    if parse_ed25519_decrypted(
        &ws.buf[..ws.buf_len],
        cipher.block_size(),
        &ws.expected_public,
        &mut ws.cached_seed,
    )
    .is_err()
    {
        volatile_zero(&mut ws.cached_seed);
        return -1;
    }
    ws.seed_ready = 1;
    0
}

unsafe extern "C" fn decrypt_raw_block_on_stack(raw: *mut libc::c_void) -> i32 {
    let ws = unsafe { &mut *raw.cast::<SecretWorkspace>() };
    let Ok((cipher, auth_tag)) = ws.decode_cipher() else {
        return -1;
    };
    let Ok((key_len, iv_len)) = ws.bcrypt.derive_key_and_iv(
        cipher,
        &ws.passphrase[..ws.passphrase_len],
        &ws.salt[..ws.salt_len],
        ws.rounds,
    ) else {
        return -1;
    };
    if cipher
        .decrypt(
            &ws.bcrypt.okm[..key_len],
            &ws.bcrypt.iv[..iv_len],
            &mut ws.buf[..ws.buf_len],
            auth_tag,
        )
        .is_err()
    {
        return -1;
    }
    0
}

unsafe extern "C" fn sign_ed25519_on_stack(raw: *mut libc::c_void) -> i32 {
    let ws = unsafe { &mut *raw.cast::<SecretWorkspace>() };
    if ws.seed_ready != 1 {
        return -1;
    }
    let key = SigningKey::from_bytes(&ws.cached_seed);
    if key
        .verifying_key()
        .to_bytes()
        .ct_eq(&ws.expected_public)
        .unwrap_u8()
        != 1
    {
        return -1;
    }
    let signature = key.sign(&ws.signed_data);
    ws.signature_out.copy_from_slice(&signature.to_bytes());
    0
}

fn parse_ed25519_decrypted(
    decrypted: &[u8],
    block_size: usize,
    expected_public: &[u8; 32],
    out_seed: &mut [u8; 32],
) -> Result<(), ()> {
    let mut r = SliceReader(decrypted);
    let c1 = r.read_u32().ok_or(())?;
    let c2 = r.read_u32().ok_or(())?;
    if c1.to_be_bytes().ct_eq(&c2.to_be_bytes()).unwrap_u8() != 1 {
        return Err(());
    }
    if r.read_prefixed().ok_or(())? != b"ssh-ed25519" {
        return Err(());
    }
    let pub_bytes = r.read_prefixed().ok_or(())?;
    if pub_bytes.len() != 32 || pub_bytes.ct_eq(expected_public).unwrap_u8() != 1 {
        return Err(());
    }
    let keypair = r.read_prefixed().ok_or(())?;
    if keypair.len() != 64 || keypair[32..64].ct_eq(expected_public).unwrap_u8() != 1 {
        return Err(());
    }
    let _comment = r.read_prefixed().ok_or(())?;
    check_openssh_padding(r.remaining(), block_size)?;

    out_seed.copy_from_slice(&keypair[..32]);
    let derived_pub = SigningKey::from_bytes(out_seed).verifying_key().to_bytes();
    if derived_pub.ct_eq(expected_public).unwrap_u8() != 1 {
        volatile_zero(out_seed);
        return Err(());
    }
    Ok(())
}

fn check_openssh_padding(rem: &[u8], block_size: usize) -> Result<(), ()> {
    if rem.len() >= block_size {
        return Err(());
    }
    let mut bad = 0u8;
    for (i, &byte) in rem.iter().enumerate() {
        bad |= byte ^ ((i + 1) as u8);
    }
    if bad != 0 {
        return Err(());
    }
    Ok(())
}

fn rewrap_sk_ed25519_handle(
    decrypted: &[u8],
    block_size: usize,
    raw_public_key: &[u8],
    expected_public: &PublicKey,
) -> Result<File, ()> {
    let mut r = SliceReader(decrypted);
    let c1 = r.read_u32().ok_or(())?;
    let c2 = r.read_u32().ok_or(())?;
    if c1.to_be_bytes().ct_eq(&c2.to_be_bytes()).unwrap_u8() != 1 {
        return Err(());
    }
    if r.read_prefixed().ok_or(())? != b"sk-ssh-ed25519@openssh.com" {
        return Err(());
    }
    let _pub_key = r.read_prefixed().ok_or(())?;
    let _app = r.read_prefixed().ok_or(())?;
    let _flags = r.read_exact(1).ok_or(())?;
    let _handle = r.read_prefixed().ok_or(())?;
    let _reserved = r.read_prefixed().ok_or(())?;
    let _comment = r.read_prefixed().ok_or(())?;
    let pad_len = r.remaining().len();
    check_openssh_padding(r.remaining(), block_size)?;

    let trimmed = if pad_len >= 8 {
        &decrypted[..decrypted.len() - 8]
    } else {
        decrypted
    };
    if trimmed.len() % 8 != 0 {
        return Err(());
    }

    let mut unencrypted = Vec::with_capacity(64 + raw_public_key.len() + trimmed.len());
    unencrypted.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_bytes(&mut unencrypted, b"none");
    push_ssh_bytes(&mut unencrypted, b"none");
    push_ssh_bytes(&mut unencrypted, b"");
    unencrypted.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_bytes(&mut unencrypted, raw_public_key);
    push_ssh_bytes(&mut unencrypted, trimmed);

    let parsed = PrivateKey::from_bytes(&unencrypted);
    volatile_zero(&mut unencrypted);
    let parsed = parsed.map_err(|_| ())?;
    if parsed.algorithm() != Algorithm::SkEd25519
        || parsed.public_key().key_data() != expected_public.key_data()
    {
        return Err(());
    }
    let pem = parsed.to_openssh(ssh_key::LineEnding::LF).map_err(|_| ())?;
    let mut mem = crate::memfd::create("sigrund-sk-handle", false).map_err(|_| ())?;
    mem.write_all(pem.as_bytes()).map_err(|_| ())?;
    let sealed = crate::memfd::seal_input(mem).map_err(|_| ())?;
    Ok(File::from(sealed))
}

fn push_ssh_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

struct KernelKeyringSeed {
    serial: libc::c_int,
    expected_public: [u8; 32],
}

impl KernelKeyringSeed {
    fn store(
        signer_id: &str,
        seed: &[u8; 32],
        expected_public: [u8; 32],
        ttl_secs: u64,
    ) -> io::Result<Self> {
        let mut desc = Vec::with_capacity(20 + signer_id.len());
        desc.extend_from_slice(b"sigrund-approve:");
        desc.extend_from_slice(signer_id.as_bytes());
        desc.push(0);
        let raw_serial = unsafe {
            libc::syscall(
                libc::SYS_add_key,
                c"user".as_ptr(),
                desc.as_ptr().cast::<libc::c_char>(),
                seed.as_ptr().cast::<libc::c_void>(),
                seed.len() as libc::size_t,
                KEY_SPEC_PROCESS_KEYRING,
            )
        };
        if raw_serial < 0 {
            return Err(io::Error::last_os_error());
        }
        let serial = libc::c_int::try_from(raw_serial)
            .map_err(|_| io::Error::other("kernel key serial out of range"))?;
        let entry = Self {
            serial,
            expected_public,
        };
        let serial_arg = libc::c_long::from(serial);
        if unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_SETPERM, serial_arg, KEY_POS_ALL) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let timeout = libc::c_uint::try_from(ttl_secs)
            .map_err(|_| invalid("passphrase cache TTL overflows kernel keyring timeout"))?;
        if unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_SET_TIMEOUT,
                serial_arg,
                libc::c_ulong::from(timeout),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(entry)
    }

    fn read_into(&self, dst: &mut [u8; 32]) -> io::Result<bool> {
        let n = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_READ,
                libc::c_long::from(self.serial),
                dst.as_mut_ptr().cast::<libc::c_void>(),
                dst.len() as libc::size_t,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(code)
                    if code == libc::ENOKEY
                        || code == libc::EKEYEXPIRED
                        || code == libc::EKEYREVOKED
                        || code == libc::EACCES =>
                {
                    Ok(false)
                }
                _ => Err(err),
            };
        }
        if n as usize != dst.len() {
            volatile_zero(dst);
            return Err(invalid("unexpected kernel keyring payload length"));
        }
        Ok(true)
    }
}

impl Drop for KernelKeyringSeed {
    fn drop(&mut self) {
        let serial_arg = libc::c_long::from(self.serial);
        unsafe {
            let _ = libc::syscall(libc::SYS_keyctl, KEYCTL_REVOKE, serial_arg);
            let _ = libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_UNLINK,
                serial_arg,
                KEY_SPEC_PROCESS_KEYRING,
            );
        }
    }
}

enum CachedUnlockKind {
    MemfdSecret(SecretArena),
    KernelKeyring(KernelKeyringSeed),
    SkKeyHandle(File),
}

struct CachedUnlock {
    signer_id: String,
    unlocked_at: Instant,
    max_ttl: Duration,
    kind: CachedUnlockKind,
}

impl CachedUnlock {
    fn expires_at(&self) -> Instant {
        self.unlocked_at + self.max_ttl
    }

    fn valid_for(&self, signer_id: &str, now: Instant, signer_ttl: Duration) -> bool {
        self.signer_id == signer_id
            && now < self.expires_at()
            && now.saturating_duration_since(self.unlocked_at) < signer_ttl
    }

    #[cfg(test)]
    fn backend(&self) -> ActiveBackend {
        match self.kind {
            CachedUnlockKind::MemfdSecret(_) => ActiveBackend::MemfdSecret,
            CachedUnlockKind::KernelKeyring(_) => ActiveBackend::KernelKeyring,
            CachedUnlockKind::SkKeyHandle(_) => ActiveBackend::SkKeyHandleMemfd,
        }
    }
}

pub(crate) struct PassphraseCache {
    encrypted: EncryptedState,
    cached: Option<CachedUnlock>,
    policy: BackendPolicy,
}

impl PassphraseCache {
    pub(crate) fn new(encrypted: EncryptedState) -> Self {
        Self {
            encrypted,
            cached: None,
            policy: BackendPolicy::Auto,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_policy(encrypted: EncryptedState, policy: BackendPolicy) -> Self {
        Self {
            encrypted,
            cached: None,
            policy,
        }
    }

    #[cfg(test)]
    pub(crate) fn active_backend(&self) -> Option<ActiveBackend> {
        self.cached.as_ref().map(CachedUnlock::backend)
    }

    pub(crate) fn evict_expired(&mut self) {
        if self
            .cached
            .as_ref()
            .is_some_and(|c| Instant::now() >= c.expires_at())
        {
            self.cached = None;
        }
    }

    pub(crate) fn next_expiry(&self) -> Option<Instant> {
        self.cached.as_ref().map(CachedUnlock::expires_at)
    }

    /// Sign immediately without touching the terminal when an opted-in
    /// `ssh-ed25519` signer already has a live cached unlock.
    pub(crate) fn try_sign_warm(
        &mut self,
        signer: &SignerConfig,
        payload: &[u8],
        check: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<Option<String>> {
        self.evict_expired();
        if signer.passphrase_cache_ttl_secs == 0 || signer.signature_type != "ssh-ed25519" {
            return Ok(None);
        }
        let encrypted = match &self.encrypted {
            EncryptedState::NotEncrypted => return Ok(None),
            EncryptedState::Unsupported(reason) => return Err(invalid(reason.clone())),
            EncryptedState::Parsed(encrypted) => encrypted.as_ref(),
        };
        let ttl = Duration::from_secs(signer.passphrase_cache_ttl_secs);
        let now = Instant::now();
        if !self
            .cached
            .as_ref()
            .is_some_and(|entry| entry.valid_for(&signer.signer_id, now, ttl))
        {
            self.cached = None;
            return Ok(None);
        }
        check()?;
        let signed_data = sshsig_signed_data(payload);
        let raw_sig = match self.cached.as_mut().map(|c| &mut c.kind) {
            Some(CachedUnlockKind::MemfdSecret(arena)) => arena.with_open(|ws, stack_top| {
                ws.signed_data.copy_from_slice(&signed_data);
                let rc = unsafe {
                    run_on_secret_stack(
                        (ws as *mut SecretWorkspace).cast(),
                        sign_ed25519_on_stack,
                        stack_top,
                    )
                };
                if rc != 0 {
                    return Err(invalid("cached memfd_secret Ed25519 signing failed"));
                }
                let out = ws.signature_out;
                volatile_zero(&mut ws.signature_out);
                Ok(Some(out))
            })?,
            Some(CachedUnlockKind::KernelKeyring(entry)) => {
                let mut arena = SecretArena::new_ephemeral_fallback()?;
                let maybe_sig = arena.with_open(|ws, stack_top| {
                    if !entry.read_into(&mut ws.cached_seed)? {
                        return Ok(None);
                    }
                    ws.expected_public.copy_from_slice(&entry.expected_public);
                    ws.seed_ready = 1;
                    ws.signed_data.copy_from_slice(&signed_data);
                    let rc = unsafe {
                        run_on_secret_stack(
                            (ws as *mut SecretWorkspace).cast(),
                            sign_ed25519_on_stack,
                            stack_top,
                        )
                    };
                    ws.seed_ready = 0;
                    volatile_zero(&mut ws.cached_seed);
                    if rc != 0 {
                        return Err(invalid("cached kernel keyring Ed25519 signing failed"));
                    }
                    let out = ws.signature_out;
                    volatile_zero(&mut ws.signature_out);
                    Ok(Some(out))
                })?;
                if maybe_sig.is_none() {
                    self.cached = None;
                }
                maybe_sig
            }
            _ => None,
        };
        let Some(raw_sig) = raw_sig else {
            return Ok(None);
        };
        check()?;
        encode_and_verify_ed25519_sshsig(&encrypted.public_key, signer, payload, &raw_sig).map(Some)
    }

    /// Unlock and sign when terminal interaction (passphrase entry and/or
    /// hardware security-key touch/PIN) is required.
    pub(crate) fn sign_interactive(
        &mut self,
        tty: &File,
        signer: &SignerConfig,
        payload: &[u8],
        check: &dyn Fn() -> io::Result<()>,
        fallback_helper: impl FnOnce(Option<&File>, &dyn Fn() -> io::Result<()>) -> io::Result<String>,
    ) -> io::Result<String> {
        self.evict_expired();
        if signer.passphrase_cache_ttl_secs == 0 {
            return fallback_helper(None, check);
        }
        match &self.encrypted {
            EncryptedState::NotEncrypted => return fallback_helper(None, check),
            EncryptedState::Unsupported(reason) => return Err(invalid(reason.clone())),
            EncryptedState::Parsed(_) => {}
        }
        if signer.signature_type == "ssh-ed25519"
            && let Some(sig) = self.try_sign_warm(signer, payload, check)?
        {
            return Ok(sig);
        }
        let EncryptedState::Parsed(encrypted) = &self.encrypted else {
            unreachable!()
        };
        let ttl = Duration::from_secs(signer.passphrase_cache_ttl_secs);

        if signer.signature_type == "sk-ssh-ed25519" {
            if let Some(cached) = self.cached.as_ref()
                && cached.valid_for(&signer.signer_id, Instant::now(), ttl)
                && let CachedUnlockKind::SkKeyHandle(file) = &cached.kind
            {
                return fallback_helper(Some(file), check);
            }
            self.cached = None;
            let handle_file = unlock_sk_handle_interactive(tty, encrypted, self.policy, check)?;
            let unlocked_at = Instant::now();
            self.cached = Some(CachedUnlock {
                signer_id: signer.signer_id.clone(),
                unlocked_at,
                max_ttl: ttl,
                kind: CachedUnlockKind::SkKeyHandle(handle_file),
            });
            let Some(CachedUnlock {
                kind: CachedUnlockKind::SkKeyHandle(file),
                ..
            }) = self.cached.as_ref()
            else {
                unreachable!()
            };
            return fallback_helper(Some(file), check);
        }

        if signer.signature_type != "ssh-ed25519" {
            return Err(invalid("unsupported SSH signer type for passphrase cache"));
        }

        // Revoke and unlink any existing cached unlock before `add_key` can
        // touch the same per-signer process-keyring description.
        self.cached = None;

        let ed_pub = encrypted
            .public_key
            .key_data()
            .ed25519()
            .ok_or_else(|| invalid("expected ssh-ed25519 public key"))?
            .0;
        let signed_data = sshsig_signed_data(payload);

        let (mut arena, use_memfd_secret) = match self.policy {
            BackendPolicy::Auto => match SecretArena::new_memfd_secret() {
                Ok(arena) => (arena, true),
                Err(_) => (SecretArena::new_ephemeral_fallback()?, false),
            },
            #[cfg(test)]
            BackendPolicy::ForceKeyring => (SecretArena::new_ephemeral_fallback()?, false),
        };

        let (raw_sig, maybe_keyring) = unlock_and_sign_ed25519(
            &mut arena,
            use_memfd_secret,
            tty,
            signer,
            encrypted,
            ed_pub,
            &signed_data,
            check,
        )?;
        let unlocked_at = Instant::now();
        self.cached = Some(CachedUnlock {
            signer_id: signer.signer_id.clone(),
            unlocked_at,
            max_ttl: ttl,
            kind: if use_memfd_secret {
                CachedUnlockKind::MemfdSecret(arena)
            } else {
                CachedUnlockKind::KernelKeyring(maybe_keyring.expect("keyring entry"))
            },
        });
        check()?;
        encode_and_verify_ed25519_sshsig(&encrypted.public_key, signer, payload, &raw_sig)
    }
}

#[allow(clippy::too_many_arguments)]
fn unlock_and_sign_ed25519(
    arena: &mut SecretArena,
    keep_in_arena: bool,
    tty: &File,
    signer: &SignerConfig,
    encrypted: &EncryptedIdentity,
    ed_pub: [u8; 32],
    signed_data: &[u8; SSHSIG_SIGNED_DATA_LEN],
    check: &dyn Fn() -> io::Result<()>,
) -> io::Result<([u8; 64], Option<KernelKeyringSeed>)> {
    let mut termios = TermiosGuard::disable_echo(tty)?;
    for attempt in 0..MAX_PASSPHRASE_ATTEMPTS {
        check()?;
        let prompt: &[u8] = if attempt == 0 {
            b"Enter passphrase: "
        } else {
            crate::approver::discard_confirmation_input(tty)?;
            b"Bad passphrase, try again: "
        };
        write_tty_prompt(tty, prompt, check)?;
        let unlocked = arena.with_open(|ws, stack_top| {
            let valid_len = read_passphrase_into(tty, ws, check)?;
            if !valid_len {
                return Ok(None);
            }
            ws.expected_public = ed_pub;
            ws.set_cipher(encrypted.cipher, encrypted.auth_tag);
            ws.rounds = encrypted.rounds;
            ws.salt_len = encrypted.salt.len();
            ws.salt[..encrypted.salt.len()].copy_from_slice(&encrypted.salt);
            ws.buf_len = encrypted.ciphertext.len();
            ws.buf[..encrypted.ciphertext.len()].copy_from_slice(&encrypted.ciphertext);
            let rc = unsafe {
                run_on_secret_stack(
                    (ws as *mut SecretWorkspace).cast(),
                    decrypt_ed25519_on_stack,
                    stack_top,
                )
            };
            if rc != 0 {
                ws.seed_ready = 0;
                volatile_zero(&mut ws.cached_seed);
                return Ok(None);
            }
            ws.signed_data.copy_from_slice(signed_data);
            let sign_rc = unsafe {
                run_on_secret_stack(
                    (ws as *mut SecretWorkspace).cast(),
                    sign_ed25519_on_stack,
                    stack_top,
                )
            };
            if sign_rc != 0 {
                ws.seed_ready = 0;
                volatile_zero(&mut ws.cached_seed);
                return Err(invalid("Ed25519 signing failed after unlock"));
            }
            let sig = ws.signature_out;
            volatile_zero(&mut ws.signature_out);
            let keyring = if keep_in_arena {
                None
            } else {
                let res = KernelKeyringSeed::store(
                    &signer.signer_id,
                    &ws.cached_seed,
                    ed_pub,
                    signer.passphrase_cache_ttl_secs,
                );
                ws.seed_ready = 0;
                volatile_zero(&mut ws.cached_seed);
                Some(res?)
            };
            Ok(Some((sig, keyring)))
        })?;
        if let Some(done) = unlocked {
            termios.restore()?;
            return Ok(done);
        }
    }
    termios.restore()?;
    Err(invalid("SSH passphrase authentication failed"))
}

fn unlock_sk_handle_interactive(
    tty: &File,
    encrypted: &EncryptedIdentity,
    policy: BackendPolicy,
    check: &dyn Fn() -> io::Result<()>,
) -> io::Result<File> {
    let mut arena = match policy {
        BackendPolicy::Auto => {
            SecretArena::new_memfd_secret().or_else(|_| SecretArena::new_ephemeral_fallback())?
        }
        #[cfg(test)]
        BackendPolicy::ForceKeyring => SecretArena::new_ephemeral_fallback()?,
    };
    let mut termios = TermiosGuard::disable_echo(tty)?;
    for attempt in 0..MAX_PASSPHRASE_ATTEMPTS {
        check()?;
        let prompt: &[u8] = if attempt == 0 {
            b"Enter passphrase: "
        } else {
            crate::approver::discard_confirmation_input(tty)?;
            b"Bad passphrase, try again: "
        };
        write_tty_prompt(tty, prompt, check)?;
        let maybe_file = arena.with_open(|ws, stack_top| {
            let valid_len = read_passphrase_into(tty, ws, check)?;
            if !valid_len {
                return Ok(None);
            }
            ws.set_cipher(encrypted.cipher, encrypted.auth_tag);
            ws.rounds = encrypted.rounds;
            ws.salt_len = encrypted.salt.len();
            ws.salt[..encrypted.salt.len()].copy_from_slice(&encrypted.salt);
            ws.buf_len = encrypted.ciphertext.len();
            ws.buf[..encrypted.ciphertext.len()].copy_from_slice(&encrypted.ciphertext);
            let rc = unsafe {
                run_on_secret_stack(
                    (ws as *mut SecretWorkspace).cast(),
                    decrypt_raw_block_on_stack,
                    stack_top,
                )
            };
            if rc != 0 {
                return Ok(None);
            }
            Ok(rewrap_sk_ed25519_handle(
                &ws.buf[..ws.buf_len],
                encrypted.cipher.block_size(),
                &encrypted.raw_public_key,
                &encrypted.public_key,
            )
            .ok())
        })?;
        if let Some(file) = maybe_file {
            termios.restore()?;
            return Ok(file);
        }
    }
    termios.restore()?;
    Err(invalid("SSH passphrase authentication failed"))
}

fn poll_tty_hangup_now(fd: libc::c_int) -> io::Result<bool> {
    let mut pfd = crate::approver::event(fd, libc::POLLIN);
    loop {
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc >= 0 {
            return Ok(pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn read_passphrase_into(
    tty: &File,
    ws: &mut SecretWorkspace,
    check: &dyn Fn() -> io::Result<()>,
) -> io::Result<bool> {
    let mut len = 0usize;
    let mut oversized = false;
    loop {
        check()?;
        let dst: *mut u8 = if !oversized && len < MAX_PASSPHRASE_BYTES {
            &raw mut ws.passphrase[len]
        } else {
            &raw mut ws.read_byte
        };
        let n = unsafe { libc::read(tty.as_raw_fd(), dst.cast::<libc::c_void>(), 1) };
        if n == 1 {
            // Compare in place inside the secret arena without binding a byte
            // local on the normal thread stack.
            let is_eol = unsafe { matches!(core::ptr::read_volatile(dst), b'\n' | b'\r') };
            if is_eol {
                unsafe {
                    core::ptr::write_volatile(dst, 0);
                }
                write_tty_prompt(tty, b"\n", check)?;
                ws.passphrase_len = if oversized { 0 } else { len };
                return Ok(!oversized);
            }
            if !oversized && len < MAX_PASSPHRASE_BYTES {
                len += 1;
            } else {
                unsafe {
                    core::ptr::write_volatile(&raw mut ws.read_byte, 0);
                }
                if !oversized {
                    volatile_zero(&mut ws.passphrase[..len]);
                    len = 0;
                    oversized = true;
                }
            }
        } else if n == 0 {
            if poll_tty_hangup_now(tty.as_raw_fd())? {
                return Err(io::Error::other("operator terminal lost"));
            }
            write_tty_prompt(tty, b"\n", check)?;
            ws.passphrase_len = if oversized { 0 } else { len };
            return Ok(!oversized);
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EIO) {
                return Err(io::Error::other("operator terminal lost"));
            }
            if !matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                return Err(err);
            }
            let mut events = [crate::approver::event(tty.as_raw_fd(), libc::POLLIN)];
            crate::approver::poll(
                &mut events,
                Some(Instant::now() + Duration::from_millis(20)),
            )?;
            let revents = events[0].revents;
            if revents & (libc::POLLERR | libc::POLLNVAL) != 0
                || (revents & libc::POLLHUP != 0 && revents & libc::POLLIN == 0)
            {
                return Err(io::Error::other("operator terminal lost"));
            }
        }
    }
}

fn write_tty_prompt(
    mut tty: &File,
    mut bytes: &[u8],
    check: &dyn Fn() -> io::Result<()>,
) -> io::Result<()> {
    while !bytes.is_empty() {
        check()?;
        match tty.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                let mut events = [crate::approver::event(tty.as_raw_fd(), libc::POLLOUT)];
                crate::approver::poll(
                    &mut events,
                    Some(Instant::now() + Duration::from_millis(20)),
                )?;
                crate::approver::check_terminal_event(events[0])?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

struct TermiosGuard<'a> {
    tty: &'a File,
    original: Option<libc::termios>,
}

impl<'a> TermiosGuard<'a> {
    fn disable_echo(tty: &'a File) -> io::Result<Self> {
        let mut original: libc::termios = unsafe { core::mem::zeroed() };
        loop {
            if unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut original) } == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        let mut muted = original;
        muted.c_lflag &= !(libc::ECHO | libc::ECHONL);
        loop {
            if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSANOW, &muted) } == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        let guard = Self {
            tty,
            original: Some(original),
        };
        crate::approver::discard_confirmation_input(tty)?;
        Ok(guard)
    }

    fn restore(&mut self) -> io::Result<()> {
        if let Some(original) = &self.original {
            // Flush any trailing linefeed or queued typeahead while ECHO is
            // still suppressed, then restore the caller's original termios.
            let flush_res = crate::approver::discard_confirmation_input(self.tty);
            loop {
                if unsafe { libc::tcsetattr(self.tty.as_raw_fd(), libc::TCSANOW, original) } == 0 {
                    self.original = None;
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
            flush_res?;
        }
        Ok(())
    }
}

impl Drop for TermiosGuard<'_> {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn sshsig_signed_data(payload: &[u8]) -> [u8; SSHSIG_SIGNED_DATA_LEN] {
    let pae_bytes = pae(WARRANT_PAYLOAD_TYPE, payload);
    let digest = Sha512::digest(&pae_bytes);
    let mut out = [0u8; SSHSIG_SIGNED_DATA_LEN];
    out[0..6].copy_from_slice(b"SSHSIG");
    out[6..10].copy_from_slice(&17u32.to_be_bytes());
    out[10..27].copy_from_slice(b"sigrun.warrant.v3");
    out[27..31].copy_from_slice(&0u32.to_be_bytes());
    out[31..35].copy_from_slice(&6u32.to_be_bytes());
    out[35..41].copy_from_slice(b"sha512");
    out[41..45].copy_from_slice(&64u32.to_be_bytes());
    out[45..109].copy_from_slice(&digest);
    out
}

fn encode_and_verify_ed25519_sshsig(
    public_key: &PublicKey,
    signer: &SignerConfig,
    payload: &[u8],
    raw_sig: &[u8; 64],
) -> io::Result<String> {
    let ssh_sig = Signature::new(Algorithm::Ed25519, raw_sig.to_vec())
        .map_err(|_| invalid("invalid Ed25519 signature bytes"))?;
    let envelope = SshSig::new(
        public_key.key_data().clone(),
        "sigrun.warrant.v3",
        HashAlg::Sha512,
        ssh_sig,
    )
    .map_err(|_| invalid("invalid SSHSIG envelope"))?;
    let encoded = STANDARD.encode(
        envelope
            .encode_vec()
            .map_err(|_| invalid("invalid SSHSIG encoding"))?,
    );
    verify_ssh_signature(
        &signer.signature_type,
        &signer.public_key,
        &encoded,
        WARRANT_PAYLOAD_TYPE,
        payload,
        signer.require_user_presence,
        signer.require_user_verification,
    )
    .map_err(|e| invalid(e.to_string()))?;
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigrund_core::config::SignerPolicyFile;
    use std::{fs, io::Read, os::fd::FromRawFd, process::Command};

    fn pty_pair() -> (File, File) {
        let (mut master, mut slave) = (-1, -1);
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    core::ptr::null_mut(),
                    core::ptr::null(),
                    core::ptr::null(),
                )
            },
            0
        );
        for fd in [master, slave] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            assert!(flags >= 0);
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                0
            );
        }
        unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) }
    }

    fn encrypted_fixture(
        dir: &std::path::Path,
        name: &str,
        cipher: &str,
        passphrase: &str,
        ttl_secs: u64,
    ) -> (EncryptedIdentity, SignerConfig) {
        let path = dir.join(name);
        assert!(
            Command::new("/usr/bin/ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ed25519",
                    "-a",
                    "2",
                    "-Z",
                    cipher,
                    "-N",
                    passphrase,
                    "-C",
                    "approver-comment",
                    "-f",
                ])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let bytes = fs::read(&path).unwrap();
        let parsed = PrivateKey::from_openssh(&bytes).unwrap();
        let encrypted = EncryptedIdentity::from_openssh(&bytes, &parsed)
            .unwrap()
            .unwrap();
        let mut signer =
            SignerPolicyFile::from_toml(include_bytes!("../../../config/signers.toml.example"))
                .unwrap()
                .signers
                .remove(0);
        signer.signature_type = "ssh-ed25519".into();
        signer.public_key = fs::read_to_string(dir.join(format!("{name}.pub"))).unwrap();
        signer.require_user_presence = false;
        signer.require_user_verification = false;
        signer.passphrase_cache_ttl_secs = ttl_secs;
        (encrypted, signer)
    }

    #[test]
    fn secret_stack_switch_executes_inside_arena_and_zeros_after_return() {
        unsafe extern "C" fn probe_stack(raw: *mut libc::c_void) -> i32 {
            let out_addr = raw.cast::<usize>();
            let mut marker = [0xA5u8; 256];
            core::hint::black_box(&mut marker);
            unsafe {
                *out_addr = marker.as_ptr().addr();
            }
            42
        }

        let mut arena = SecretArena::new_memfd_secret()
            .or_else(|_| SecretArena::new_ephemeral_fallback())
            .unwrap();
        let stack_low = arena.arena_ptr().addr();
        let stack_high = arena.stack_top().addr();
        let mut observed_sp = 0usize;
        let rc = arena
            .with_open(|_ws, stack_top| {
                Ok(unsafe {
                    run_on_secret_stack((&raw mut observed_sp).cast(), probe_stack, stack_top)
                })
            })
            .unwrap();
        assert_eq!(rc, 42);
        assert!(
            (stack_low..stack_high).contains(&observed_sp),
            "local variable {observed_sp:#x} was not inside secret stack {stack_low:#x}..{stack_high:#x}"
        );
        arena.unprotect().unwrap();
        assert!(
            arena.stack_slice_mut().iter().all(|&b| b == 0),
            "secret stack retained non-zero bytes after return"
        );
    }

    #[test]
    fn memfd_secret_and_keyring_fallback_decrypt_openssh_ciphers_reprompt_and_expire() {
        let dir = tempfile::tempdir().unwrap();
        for (cipher, policy, expected_backend) in [
            (
                "aes256-ctr",
                BackendPolicy::Auto,
                Some(ActiveBackend::MemfdSecret),
            ),
            (
                "chacha20-poly1305@openssh.com",
                BackendPolicy::Auto,
                Some(ActiveBackend::MemfdSecret),
            ),
            (
                "aes256-gcm@openssh.com",
                BackendPolicy::ForceKeyring,
                Some(ActiveBackend::KernelKeyring),
            ),
            (
                "aes128-cbc",
                BackendPolicy::ForceKeyring,
                Some(ActiveBackend::KernelKeyring),
            ),
        ] {
            let (encrypted, mut signer) =
                encrypted_fixture(dir.path(), cipher, cipher, "correct-horse-battery", 60);
            let probe_memfd = SecretArena::new_memfd_secret().is_ok();
            let mut cache =
                PassphraseCache::with_policy(EncryptedState::Parsed(Box::new(encrypted)), policy);
            assert!(
                cache
                    .try_sign_warm(&signer, b"first warrant", &|| Ok(()))
                    .unwrap()
                    .is_none()
            );

            let (mut master, tty) = pty_pair();
            let sig1 = std::thread::scope(|scope| {
                let operator = scope.spawn(|| {
                    let mut seen = Vec::new();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !seen.ends_with(b"Enter passphrase: ") {
                        assert!(Instant::now() < deadline);
                        let mut buf = [0u8; 256];
                        if let Ok(n) = master.read(&mut buf) {
                            seen.extend_from_slice(&buf[..n]);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    master.write_all(b"wrong-passphrase\n").unwrap();
                    while !seen.ends_with(b"Bad passphrase, try again: ") {
                        assert!(Instant::now() < deadline);
                        let mut buf = [0u8; 256];
                        if let Ok(n) = master.read(&mut buf) {
                            seen.extend_from_slice(&buf[..n]);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    master.write_all(b"correct-horse-battery\n").unwrap();
                });
                let res =
                    cache.sign_interactive(&tty, &signer, b"first warrant", &|| Ok(()), |_, _| {
                        panic!("software Ed25519 cache should not invoke ssh-keygen")
                    });
                operator.join().unwrap();
                res.unwrap()
            });

            if matches!(policy, BackendPolicy::Auto) && probe_memfd {
                assert_eq!(cache.active_backend(), expected_backend);
            } else {
                assert_eq!(cache.active_backend(), Some(ActiveBackend::KernelKeyring));
            }
            verify_ssh_signature(
                "ssh-ed25519",
                &signer.public_key,
                &sig1,
                WARRANT_PAYLOAD_TYPE,
                b"first warrant",
                false,
                false,
            )
            .unwrap();

            // Warm cache signs a distinct payload without touching any terminal.
            drop(master);
            drop(tty);
            let sig2 = cache
                .try_sign_warm(&signer, b"second warrant", &|| Ok(()))
                .unwrap()
                .expect("warm cache signature");
            assert_ne!(sig1, sig2);
            verify_ssh_signature(
                "ssh-ed25519",
                &signer.public_key,
                &sig2,
                WARRANT_PAYLOAD_TYPE,
                b"second warrant",
                false,
                false,
            )
            .unwrap();

            // A signer that opted out (ttl = 0) never uses the cached unlock.
            signer.passphrase_cache_ttl_secs = 0;
            assert!(
                cache
                    .try_sign_warm(&signer, b"third warrant", &|| Ok(()))
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn expired_cache_evicts_and_requires_fresh_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        for policy in [BackendPolicy::Auto, BackendPolicy::ForceKeyring] {
            let (encrypted, signer) = encrypted_fixture(
                dir.path(),
                &format!("exp-{policy:?}"),
                "aes256-ctr",
                "short-lived-secret",
                1,
            );
            let mut cache =
                PassphraseCache::with_policy(EncryptedState::Parsed(Box::new(encrypted)), policy);
            let (mut master, tty) = pty_pair();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let mut seen = Vec::new();
                    while !seen.ends_with(b"Enter passphrase: ") {
                        let mut buf = [0u8; 128];
                        if let Ok(n) = master.read(&mut buf) {
                            seen.extend_from_slice(&buf[..n]);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    master.write_all(b"short-lived-secret\n").unwrap();
                });
                cache
                    .sign_interactive(&tty, &signer, b"payload", &|| Ok(()), |_, _| unreachable!())
                    .unwrap();
            });
            assert!(cache.active_backend().is_some());
            std::thread::sleep(Duration::from_millis(1100));
            assert!(
                cache
                    .try_sign_warm(&signer, b"payload-after-ttl", &|| Ok(()))
                    .unwrap()
                    .is_none()
            );
            assert!(cache.active_backend().is_none());
        }
    }

    #[test]
    fn encrypted_sk_ed25519_key_unwraps_handle_into_sealed_readonly_memfd_and_caches() {
        let ed_pub = ssh_key::public::Ed25519PublicKey(
            SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes(),
        );
        let sk_priv = ssh_key::private::SkEd25519::new(
            ssh_key::public::SkEd25519::new(ed_pub, "ssh:"),
            0x01,
            vec![0x42; 64],
        )
        .unwrap();
        let unencrypted = PrivateKey::new(
            ssh_key::private::KeypairData::SkEd25519(sk_priv),
            "sk-comment",
        )
        .unwrap();
        let raw_unenc = unencrypted.to_bytes().unwrap();
        // Parse the unencrypted openssh-key-v1 sections and encrypt the private block.
        let mut r = SliceReader(&raw_unenc);
        assert_eq!(r.read_exact(15).unwrap(), b"openssh-key-v1\0");
        assert_eq!(r.read_str().unwrap(), "none");
        assert_eq!(r.read_str().unwrap(), "none");
        assert_eq!(r.read_prefixed().unwrap(), b"");
        assert_eq!(r.read_u32().unwrap(), 1);
        let raw_pub = r.read_prefixed().unwrap();
        let plain_block = r.read_prefixed().unwrap();
        assert!(r.is_empty());
        // Pad from 8-byte alignment to 16-byte AES-256-CTR block alignment if needed.
        let mut padded = plain_block.to_vec();
        if padded.len() % 16 != 0 {
            let mut inner = SliceReader(plain_block);
            let _ = (inner.read_u32(), inner.read_u32(), inner.read_prefixed());
            let _ = (
                inner.read_prefixed(),
                inner.read_prefixed(),
                inner.read_exact(1),
            );
            let _ = (
                inner.read_prefixed(),
                inner.read_prefixed(),
                inner.read_prefixed(),
            );
            let old_pad = inner.remaining().len();
            padded.truncate(plain_block.len() - old_pad);
            let new_pad = (16 - (padded.len() % 16)) % 16;
            for i in 1..=new_pad {
                padded.push(i as u8);
            }
        }
        let salt = [0x33u8; 16];
        let rounds = 2u32;
        let mut scratch: BcryptScratch = unsafe { core::mem::zeroed() };
        let (klen, ivlen) = scratch
            .derive_key_and_iv(Cipher::Aes256Ctr, b"yubikey-file-pass", &salt, rounds)
            .unwrap();
        Cipher::Aes256Ctr
            .encrypt(&scratch.okm[..klen], &scratch.iv[..ivlen], &mut padded)
            .unwrap();

        let mut blob = Vec::new();
        blob.extend_from_slice(b"openssh-key-v1\0");
        push_ssh_bytes(&mut blob, b"aes256-ctr");
        push_ssh_bytes(&mut blob, b"bcrypt");
        let mut kdf_opts = Vec::new();
        push_ssh_bytes(&mut kdf_opts, &salt);
        kdf_opts.extend_from_slice(&rounds.to_be_bytes());
        push_ssh_bytes(&mut blob, &kdf_opts);
        blob.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_bytes(&mut blob, raw_pub);
        push_ssh_bytes(&mut blob, &padded);
        let pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            STANDARD.encode(&blob)
        );

        let parsed = PrivateKey::from_openssh(pem.as_bytes()).unwrap();
        let encrypted = EncryptedIdentity::from_openssh(pem.as_bytes(), &parsed)
            .unwrap()
            .unwrap();
        let mut signer =
            SignerPolicyFile::from_toml(include_bytes!("../../../config/signers.toml.example"))
                .unwrap()
                .signers
                .remove(0);
        signer.signature_type = "sk-ssh-ed25519".into();
        signer.public_key = unencrypted.public_key().to_openssh().unwrap();
        signer.passphrase_cache_ttl_secs = 60;

        let mut cache = PassphraseCache::new(EncryptedState::Parsed(Box::new(encrypted)));
        // Hardware keys never bypass terminal handoff via try_sign_warm.
        assert!(
            cache
                .try_sign_warm(&signer, b"payload", &|| Ok(()))
                .unwrap()
                .is_none()
        );
        let (mut master, tty) = pty_pair();
        let out1 = std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut seen = Vec::new();
                while !seen.ends_with(b"Enter passphrase: ") {
                    let mut buf = [0u8; 128];
                    if let Ok(n) = master.read(&mut buf) {
                        seen.extend_from_slice(&buf[..n]);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                master.write_all(b"yubikey-file-pass\n").unwrap();
            });
            cache
                .sign_interactive(&tty, &signer, b"payload", &|| Ok(()), |override_fd, _| {
                    let mut file = override_fd.expect("unwrapped sk handle memfd");
                    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
                    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
                    let mut unwrapped = String::new();
                    file.read_to_string(&mut unwrapped).unwrap();
                    let decoded = PrivateKey::from_openssh(&unwrapped).unwrap();
                    assert!(!decoded.is_encrypted());
                    assert_eq!(decoded.algorithm(), Algorithm::SkEd25519);
                    Ok("sk-helper-sig-1".into())
                })
                .unwrap()
        });
        assert_eq!(out1, "sk-helper-sig-1");
        assert_eq!(
            cache.active_backend(),
            Some(ActiveBackend::SkKeyHandleMemfd)
        );

        // Subsequent signature reuses the sealed key-handle memfd without prompting on TTY.
        drop(master);
        drop(tty);
        let (_closed_master, unused_tty) = pty_pair();
        let out2 = cache
            .sign_interactive(
                &unused_tty,
                &signer,
                b"payload2",
                &|| Ok(()),
                |override_fd, _| {
                    let file = override_fd.expect("cached sk handle memfd");
                    assert_eq!(
                        unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_SET) },
                        0
                    );
                    let mut unwrapped = String::new();
                    (&*file).read_to_string(&mut unwrapped).unwrap();
                    assert!(!PrivateKey::from_openssh(&unwrapped).unwrap().is_encrypted());
                    Ok("sk-helper-sig-2".into())
                },
            )
            .unwrap();
        assert_eq!(out2, "sk-helper-sig-2");
    }

    #[test]
    fn arena_supports_16k_and_64k_page_geometries_and_register_pressure() {
        unsafe extern "C" fn probe_heavy_registers(raw: *mut libc::c_void) -> i32 {
            let out_addr = raw.cast::<usize>();
            let mut gprs = [0x55AA_55AA_55AA_55AAu64; 16];
            let mut vecs = [0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0u128; 16];
            core::hint::black_box(&mut gprs);
            core::hint::black_box(&mut vecs);
            for i in 0..16 {
                gprs[i] = gprs[i].wrapping_mul(17).wrapping_add(i as u64);
                vecs[i] ^= (gprs[i] as u128) << 64 | (gprs[15 - i] as u128);
            }
            core::hint::black_box(&gprs);
            core::hint::black_box(&vecs);
            unsafe {
                *out_addr = vecs.as_ptr().addr();
            }
            77
        }

        let probe_memfd = SecretArena::new_memfd_secret().is_ok();
        for page_size in [4096usize, 16 * 1024, 64 * 1024] {
            let geom = ArenaGeometry::for_page_size(page_size).unwrap();
            assert_eq!(geom.guard_bytes, page_size);
            assert_eq!(geom.stack_bytes % page_size, 0);
            assert_eq!(geom.arena_bytes % page_size, 0);
            assert_eq!(geom.total_map_bytes % page_size, 0);

            let mut arenas = vec![SecretArena::new_ephemeral_fallback_with_geometry(geom).unwrap()];
            if probe_memfd {
                arenas.push(SecretArena::new_memfd_secret_with_geometry(geom).unwrap());
            }
            for mut arena in arenas {
                let base_addr = arena.base.as_ptr().addr();
                let stack_low = arena.arena_ptr().addr();
                let stack_high = arena.stack_top().addr();
                assert_eq!(stack_low - base_addr, page_size);
                assert_eq!(arena.workspace_ptr().addr() - stack_low, geom.stack_bytes);

                // Keep live values under register pressure across `run_on_secret_stack`
                // to guard against input/scratch register collisions (C-1).
                let live = [
                    core::hint::black_box(0x101usize),
                    core::hint::black_box(0x202usize),
                    core::hint::black_box(0x303usize),
                    core::hint::black_box(0x404usize),
                    core::hint::black_box(0x505usize),
                    core::hint::black_box(0x606usize),
                    core::hint::black_box(0x707usize),
                    core::hint::black_box(0x808usize),
                    core::hint::black_box(0x909usize),
                    core::hint::black_box(0xA0Ausize),
                    core::hint::black_box(0xB0Busize),
                    core::hint::black_box(0xC0Cusize),
                ];
                let mut observed_sp = 0usize;
                let rc = arena
                    .with_open(|_ws, stack_top| {
                        Ok(unsafe {
                            run_on_secret_stack(
                                (&raw mut observed_sp).cast(),
                                probe_heavy_registers,
                                stack_top,
                            )
                        })
                    })
                    .unwrap();
                assert_eq!(rc, 77);
                assert_eq!(
                    live.iter().copied().sum::<usize>(),
                    0x101
                        + 0x202
                        + 0x303
                        + 0x404
                        + 0x505
                        + 0x606
                        + 0x707
                        + 0x808
                        + 0x909
                        + 0xA0A
                        + 0xB0B
                        + 0xC0C
                );
                assert!(
                    (stack_low..stack_high).contains(&observed_sp),
                    "observed_sp {observed_sp:#x} outside {stack_low:#x}..{stack_high:#x} for page_size={page_size}"
                );
                arena.unprotect().unwrap();
                assert!(arena.stack_slice_mut().iter().all(|&b| b == 0));
            }
        }
    }

    #[test]
    fn crlf_and_queued_typeahead_do_not_burn_passphrase_retries() {
        let dir = tempfile::tempdir().unwrap();
        let (encrypted, signer) = encrypted_fixture(
            dir.path(),
            "crlf-retry",
            "aes256-ctr",
            "correct-horse-battery",
            60,
        );
        let mut cache = PassphraseCache::new(EncryptedState::Parsed(Box::new(encrypted)));
        let (mut master, tty) = pty_pair();
        let mut original: libc::termios = unsafe { core::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut original) },
            0
        );

        let (sig, mut transcript) = std::thread::scope(|scope| {
            let operator = scope.spawn(|| {
                let mut seen = Vec::new();
                let deadline = Instant::now() + Duration::from_secs(5);
                let wait_prompt = |seen: &mut Vec<u8>, master: &mut File, suffix: &[u8]| {
                    while !seen.ends_with(suffix) {
                        assert!(Instant::now() < deadline);
                        let mut buf = [0u8; 256];
                        if let Ok(n) = master.read(&mut buf) {
                            seen.extend_from_slice(&buf[..n]);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                };

                wait_prompt(&mut seen, &mut master, b"Enter passphrase: ");
                // Attempt 1 fails with CRLF: the trailing '\n' must NOT burn attempt 2.
                master.write_all(b"wrong-one\r\n").unwrap();
                wait_prompt(&mut seen, &mut master, b"Bad passphrase, try again: ");
                std::thread::sleep(Duration::from_millis(60));
                let mut extra = [0u8; 256];
                while let Ok(n) = master.read(&mut extra) {
                    if n == 0 {
                        break;
                    }
                    seen.extend_from_slice(&extra[..n]);
                }
                let retry_count = seen
                    .windows(b"Bad passphrase, try again: ".len())
                    .filter(|w| *w == b"Bad passphrase, try again: ")
                    .count();
                assert_eq!(retry_count, 1, "CRLF burned an extra retry attempt");

                // Attempt 2 also fails with CRLF; attempt 3 must still be available.
                master.write_all(b"wrong-two\r\n").unwrap();
                while seen
                    .windows(b"Bad passphrase, try again: ".len())
                    .filter(|w| *w == b"Bad passphrase, try again: ")
                    .count()
                    < 2
                {
                    assert!(Instant::now() < deadline);
                    let mut buf = [0u8; 256];
                    if let Ok(n) = master.read(&mut buf) {
                        seen.extend_from_slice(&buf[..n]);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }

                // Attempt 3 succeeds despite CRLF + trailing queued bytes.
                master
                    .write_all(b"correct-horse-battery\r\nQUEUED-AFTER-SUBMIT")
                    .unwrap();
                seen
            });
            let sig = cache
                .sign_interactive(
                    &tty,
                    &signer,
                    b"crlf-payload",
                    &|| Ok(()),
                    |_, _| unreachable!(),
                )
                .unwrap();
            let seen = operator.join().unwrap();
            (sig, seen)
        });
        let mut tail = [0u8; 256];
        while let Ok(n) = master.read(&mut tail) {
            if n == 0 {
                break;
            }
            transcript.extend_from_slice(&tail[..n]);
        }

        let text = String::from_utf8_lossy(&transcript);
        assert!(!text.contains("correct-horse-battery"));
        assert!(!text.contains("QUEUED-AFTER-SUBMIT"));
        let mut restored: libc::termios = unsafe { core::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut restored) },
            0
        );
        assert_eq!(restored.c_lflag, original.c_lflag);
        verify_ssh_signature(
            "ssh-ed25519",
            &signer.public_key,
            &sig,
            WARRANT_PAYLOAD_TYPE,
            b"crlf-payload",
            false,
            false,
        )
        .unwrap();
    }

    #[test]
    fn canonical_veof_submits_attempt_while_pty_hangup_reports_terminal_lost() {
        let dir = tempfile::tempdir().unwrap();
        let (encrypted, signer) = encrypted_fixture(
            dir.path(),
            "veof-vs-hup",
            "aes256-ctr",
            "veof-recover-secret",
            60,
        );

        // 1. Canonical Ctrl+D (VEOF = 0x04) on a live PTY reprompts instead of killing the session.
        let mut cache = PassphraseCache::new(EncryptedState::Parsed(Box::new(encrypted)));
        let (mut master, tty) = pty_pair();
        let sig = std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut seen = Vec::new();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !seen.ends_with(b"Enter passphrase: ") {
                    assert!(Instant::now() < deadline);
                    let mut buf = [0u8; 128];
                    if let Ok(n) = master.read(&mut buf) {
                        seen.extend_from_slice(&buf[..n]);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                // Send ASCII EOT (Ctrl+D / VEOF in default ICANON termios).
                master.write_all(b"\x04").unwrap();
                while !seen.ends_with(b"Bad passphrase, try again: ") {
                    assert!(Instant::now() < deadline);
                    let mut buf = [0u8; 128];
                    if let Ok(n) = master.read(&mut buf) {
                        seen.extend_from_slice(&buf[..n]);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                master.write_all(b"veof-recover-secret\n").unwrap();
            });
            cache
                .sign_interactive(
                    &tty,
                    &signer,
                    b"veof-payload",
                    &|| Ok(()),
                    |_, _| unreachable!(),
                )
                .unwrap()
        });
        verify_ssh_signature(
            "ssh-ed25519",
            &signer.public_key,
            &sig,
            WARRANT_PAYLOAD_TYPE,
            b"veof-payload",
            false,
            false,
        )
        .unwrap();

        // 2. Closing the PTY master during passphrase entry reports "operator terminal lost".
        let (encrypted2, signer2) =
            encrypted_fixture(dir.path(), "pty-hangup", "aes256-ctr", "never-entered", 60);
        let mut hup_cache = PassphraseCache::new(EncryptedState::Parsed(Box::new(encrypted2)));
        let (mut hup_master, hup_tty) = pty_pair();
        let err = std::thread::scope(|scope| {
            scope.spawn(move || {
                let mut seen = Vec::new();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !seen.ends_with(b"Enter passphrase: ") {
                    assert!(Instant::now() < deadline);
                    let mut buf = [0u8; 128];
                    if let Ok(n) = hup_master.read(&mut buf) {
                        seen.extend_from_slice(&buf[..n]);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                drop(hup_master);
            });
            hup_cache
                .sign_interactive(
                    &hup_tty,
                    &signer2,
                    b"hup-payload",
                    &|| Ok(()),
                    |_, _| unreachable!(),
                )
                .unwrap_err()
        });
        assert_eq!(err.to_string(), "operator terminal lost");
        assert!(hup_cache.active_backend().is_none());
    }

    #[test]
    fn unsupported_high_round_kdf_delegates_when_opted_out_and_fails_when_opted_in() {
        let signing_key = SigningKey::from_bytes(&[0x5A; 32]);
        let ed_pub = ssh_key::public::Ed25519PublicKey(signing_key.verifying_key().to_bytes());
        let ed_priv = ssh_key::private::Ed25519Keypair {
            public: ed_pub,
            private: ssh_key::private::Ed25519PrivateKey::from_bytes(&signing_key.to_bytes()),
        };
        let unencrypted =
            PrivateKey::new(ssh_key::private::KeypairData::Ed25519(ed_priv), "hi-rounds").unwrap();
        let raw_unenc = unencrypted.to_bytes().unwrap();
        let mut r = SliceReader(&raw_unenc);
        let _ = (
            r.read_exact(15),
            r.read_str(),
            r.read_str(),
            r.read_prefixed(),
            r.read_u32(),
        );
        let raw_pub = r.read_prefixed().unwrap();

        let mut blob = Vec::new();
        blob.extend_from_slice(b"openssh-key-v1\0");
        push_ssh_bytes(&mut blob, b"aes256-ctr");
        push_ssh_bytes(&mut blob, b"bcrypt");
        let mut kdf_opts = Vec::new();
        push_ssh_bytes(&mut kdf_opts, &[0x44; 16]);
        kdf_opts.extend_from_slice(&(MAX_BCRYPT_ROUNDS + 1).to_be_bytes());
        push_ssh_bytes(&mut blob, &kdf_opts);
        blob.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_bytes(&mut blob, raw_pub);
        push_ssh_bytes(&mut blob, &[0xAA; 64]);
        let pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            STANDARD.encode(&blob)
        );

        let parsed = PrivateKey::from_openssh(pem.as_bytes()).unwrap();
        let classified = EncryptedIdentity::classify_openssh(pem.as_bytes(), &parsed);
        assert!(matches!(classified, EncryptedState::Unsupported(_)));

        let mut signer =
            SignerPolicyFile::from_toml(include_bytes!("../../../config/signers.toml.example"))
                .unwrap()
                .signers
                .remove(0);
        signer.signature_type = "ssh-ed25519".into();
        signer.public_key = unencrypted.public_key().to_openssh().unwrap();
        signer.require_user_presence = false;
        signer.require_user_verification = false;

        // Opted-out signer (passphrase_cache_ttl_secs == 0) delegates cleanly to ssh-keygen.
        signer.passphrase_cache_ttl_secs = 0;
        let mut cache = PassphraseCache::new(classified);
        let (_master, tty) = pty_pair();
        assert!(
            cache
                .try_sign_warm(&signer, b"payload", &|| Ok(()))
                .unwrap()
                .is_none()
        );
        let delegated = cache
            .sign_interactive(&tty, &signer, b"payload", &|| Ok(()), |override_fd, _| {
                assert!(override_fd.is_none());
                Ok("delegated-to-ssh-keygen".into())
            })
            .unwrap();
        assert_eq!(delegated, "delegated-to-ssh-keygen");

        // Opted-in signer (passphrase_cache_ttl_secs > 0) rejects the out-of-bounds KDF.
        signer.passphrase_cache_ttl_secs = 60;
        let err = cache
            .try_sign_warm(&signer, b"payload", &|| Ok(()))
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("SSH bcrypt parameters out of bounds")
        );
        let err = cache
            .sign_interactive(&tty, &signer, b"payload", &|| Ok(()), |_, _| {
                panic!("opted-in unsupported key must not silently fall back")
            })
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("SSH bcrypt parameters out of bounds")
        );
    }

    #[test]
    fn keyring_cache_binds_signer_id_and_cleanly_replaces_same_signer_entry() {
        let dir = tempfile::tempdir().unwrap();
        let (encrypted, mut signer) = encrypted_fixture(
            dir.path(),
            "keyring-rekey",
            "aes256-ctr",
            "keyring-passphrase",
            60,
        );
        signer.signer_id = "operator-primary".into();
        let mut cache = PassphraseCache::with_policy(
            EncryptedState::Parsed(Box::new(encrypted)),
            BackendPolicy::ForceKeyring,
        );

        let unlock_once = |cache: &mut PassphraseCache, signer: &SignerConfig, msg: &[u8]| {
            let (mut master, tty) = pty_pair();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let mut seen = Vec::new();
                    while !seen.ends_with(b"Enter passphrase: ") {
                        let mut buf = [0u8; 128];
                        if let Ok(n) = master.read(&mut buf) {
                            seen.extend_from_slice(&buf[..n]);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    master.write_all(b"keyring-passphrase\n").unwrap();
                });
                cache
                    .sign_interactive(&tty, signer, msg, &|| Ok(()), |_, _| unreachable!())
                    .unwrap()
            })
        };

        // Initial unlock stores key in process keyring.
        let _ = unlock_once(&mut cache, &signer, b"msg-1");
        assert_eq!(cache.active_backend(), Some(ActiveBackend::KernelKeyring));

        // After 2.1s, a policy reload that tightened passphrase_cache_ttl_secs to 2s
        // enters sign_interactive while the 60s CachedUnlock is still populated in
        // `self.cached` and re-unlocks under the same "sigrund-approve:operator-primary"
        // description without revoking the new serial when dropping the old entry.
        std::thread::sleep(Duration::from_millis(2100));
        signer.passphrase_cache_ttl_secs = 2;
        assert!(cache.active_backend().is_some());
        let _ = unlock_once(&mut cache, &signer, b"msg-2");
        let warm_sig = cache
            .try_sign_warm(&signer, b"msg-3", &|| Ok(()))
            .unwrap()
            .expect("newly replaced keyring entry must remain live");
        verify_ssh_signature(
            "ssh-ed25519",
            &signer.public_key,
            &warm_sig,
            WARRANT_PAYLOAD_TYPE,
            b"msg-3",
            false,
            false,
        )
        .unwrap();

        // A different signer_id cannot consume the cached unlock.
        let mut other_id = signer;
        other_id.signer_id = "operator-other".into();
        assert!(
            cache
                .try_sign_warm(&other_id, b"msg-4", &|| Ok(()))
                .unwrap()
                .is_none()
        );
        assert!(cache.active_backend().is_none());
    }
}
