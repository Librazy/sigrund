//! Host-administered domain registrations. Runtime uses immutable startup state.
use sigrund_core::{json::canonical_bytes, workload::RegisteredDomain};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path},
};

pub const REGISTRY: &str = "/etc/sigrund/selinux-domains.d";
const MAX_DESCRIPTOR_SIZE: usize = 65536;
const DIRECTORY_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY;

unsafe extern "C" {
    fn sigrund_initial_userns() -> i32;
}

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

fn syscall_result(result: i32) -> io::Result<i32> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn open_at(parent: &File, name: &CStr, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    let fd = syscall_result(unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    })?;
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn secure_file(file: File, directory: bool) -> io::Result<File> {
    let metadata = file.metadata()?;
    if metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        return Err(invalid(
            "registry paths must be root-owned and not group/other writable",
        ));
    }
    Ok(file)
}
fn open_directory(path: &Path) -> io::Result<File> {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(invalid("expected absolute registry path"));
    }
    let mut parent = secure_file(File::open("/")?, true)?;
    for component in components {
        let Component::Normal(name) = component else {
            return Err(invalid("invalid registry path component"));
        };
        let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
        parent = secure_file(open_at(&parent, &name, DIRECTORY_FLAGS, 0)?, true)?;
    }
    Ok(parent)
}

fn registry_location(path: &Path) -> io::Result<(File, CString)> {
    let parent = open_directory(path.parent().expect("registry parent"))?;
    let name = CString::new(path.file_name().expect("registry name").as_bytes())
        .map_err(io::Error::other)?;
    Ok((parent, name))
}

fn open_registry(path: &Path, create: bool) -> io::Result<File> {
    let (parent, name) = registry_location(path)?;
    match open_at(&parent, &name, DIRECTORY_FLAGS, 0) {
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
            let created = match syscall_result(unsafe {
                libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o755)
            }) {
                Ok(_) => true,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
                Err(error) => return Err(error),
            };
            let registry = secure_file(open_at(&parent, &name, DIRECTORY_FLAGS, 0)?, true)?;
            if created {
                syscall_result(unsafe { libc::fchmod(registry.as_raw_fd(), 0o755) })?;
                registry.sync_all()?;
                parent.sync_all()?;
            }
            Ok(registry)
        }
        result => secure_file(result?, true),
    }
}

fn read_descriptor(reader: impl Read) -> io::Result<RegisteredDomain> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_DESCRIPTOR_SIZE as u64 + 1)
        .read_to_end(&mut bytes)?;
    parse(&bytes)
}

pub fn read_descriptor_file(path: &Path) -> io::Result<RegisteredDomain> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("domain descriptor must be a regular file"));
    }
    read_descriptor(file)
}

pub fn parse(bytes: &[u8]) -> io::Result<RegisteredDomain> {
    if bytes.len() > MAX_DESCRIPTOR_SIZE {
        return Err(invalid("oversized domain descriptor"));
    }
    let domain: RegisteredDomain =
        toml::from_str(std::str::from_utf8(bytes).map_err(io::Error::other)?)
            .map_err(io::Error::other)?;
    domain.validate().map_err(io::Error::other)?;
    Ok(domain)
}
fn verify_selinuxfs(file: File) -> io::Result<File> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { stat.assume_init() }.f_type != 0xf97cff8c {
        return Err(invalid("expected genuine selinuxfs"));
    }
    Ok(file)
}

fn kernel_file(path: &Path, writable: bool) -> io::Result<File> {
    verify_selinuxfs(
        OpenOptions::new()
            .read(true)
            .write(writable)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?,
    )
}

fn kernel_directory(path: &Path) -> io::Result<File> {
    verify_selinuxfs(
        OpenOptions::new()
            .read(true)
            .custom_flags(DIRECTORY_FLAGS | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?,
    )
}

fn read_active_booleans(path: &Path) -> io::Result<BTreeMap<String, bool>> {
    let directory = kernel_directory(path)?;
    let mut booleans = BTreeMap::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
        let name = entry?.file_name();
        let cname = CString::new(name.as_bytes()).map_err(io::Error::other)?;
        let mut text = String::new();
        verify_selinuxfs(open_at(&directory, &cname, libc::O_RDONLY, 0)?)?
            .take(128)
            .read_to_string(&mut text)?;
        let active = match text.split_whitespace().next() {
            Some("0") => false,
            Some("1") => true,
            _ => return Err(invalid("invalid active SELinux boolean")),
        };
        booleans.insert(
            name.into_string()
                .map_err(|_| invalid("invalid boolean name"))?,
            active,
        );
    }
    Ok(booleans)
}

pub fn policy_fingerprint(context: &str) -> io::Result<String> {
    RegisteredDomain::validate_context(context).map_err(io::Error::other)?;
    let guard = crate::lsm::PolicyGuard::open(context)?;
    verify_canonical_context(context)?;
    fingerprint_in_epoch(&guard)
}

pub(crate) fn fingerprint_in_epoch(guard: &crate::lsm::PolicyGuard) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    guard.check()?;
    let mut digest = Sha256::new();
    digest.update(b"sigrund.loaded-policy-snapshot.v1\0");
    let mut policy = kernel_file(Path::new("/sys/fs/selinux/policy"), false)?;
    let mut buffer = [0u8; 65536];
    loop {
        let count = policy.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    let booleans = read_active_booleans(Path::new("/sys/fs/selinux/booleans"))?;
    digest.update(b"\0active-booleans\0");
    digest.update(canonical_bytes(&booleans).map_err(io::Error::other)?);
    guard.check()?;
    Ok(format!("{:x}", digest.finalize()))
}
fn verify_canonical_context(context: &str) -> io::Result<()> {
    let mut file = kernel_file(Path::new("/sys/fs/selinux/context"), true)?;
    let input = CString::new(context).map_err(io::Error::other)?;
    // The selinuxfs transaction returns the raw context for the resolved SID.
    let input = input.as_bytes_with_nul();
    if file.write(input)? != input.len() {
        return Err(invalid("incomplete SELinux context query"));
    }
    let mut bytes = Vec::new();
    file.take(4098).read_to_end(&mut bytes)?;
    if bytes.len() > 4097 {
        return Err(invalid("oversized canonical SELinux context"));
    }
    let canonical = CStr::from_bytes_with_nul(&bytes)
        .map_err(io::Error::other)?
        .to_str()
        .map_err(io::Error::other)?;
    if canonical != context {
        return Err(invalid(&format!(
            "SELinux context is not canonical; use and sign {canonical}"
        )));
    }
    Ok(())
}

pub fn check(domain: &RegisteredDomain) -> io::Result<()> {
    domain.validate().map_err(io::Error::other)?;
    let guard = crate::lsm::PolicyGuard::open(&domain.context)?;
    check_in_epoch(domain, &guard, &fingerprint_in_epoch(&guard)?)
}

pub(crate) fn check_in_epoch(
    domain: &RegisteredDomain,
    guard: &crate::lsm::PolicyGuard,
    fingerprint: &str,
) -> io::Result<()> {
    guard.verify_domain(&domain.context)?;
    verify_canonical_context(&domain.context)?;
    guard.verify_domain(crate::lsm::DAEMON_CONTEXT)?;
    for (source, target, class, permissions) in [
        (
            domain.context.as_str(),
            "system_u:object_r:sigrund_runtime_t:s0",
            "file",
            "entrypoint,execute,read,open,getattr,map",
        ),
        (
            crate::lsm::DAEMON_CONTEXT,
            domain.context.as_str(),
            "process",
            "transition,ptrace,signal,sigkill,sigstop,getattr",
        ),
        (
            crate::lsm::DAEMON_CONTEXT,
            domain.context.as_str(),
            "process2",
            "nnp_transition,nosuid_transition",
        ),
        (
            domain.context.as_str(),
            crate::lsm::DAEMON_CONTEXT,
            "fd",
            "use",
        ),
        (
            domain.context.as_str(),
            crate::lsm::DAEMON_CONTEXT,
            "file",
            "entrypoint,execute,read,open,getattr,map",
        ),
        (
            domain.context.as_str(),
            crate::lsm::REQUESTER_CONTEXT,
            "fd",
            "use",
        ),
        (
            domain.context.as_str(),
            crate::lsm::REQUESTER_CONTEXT,
            "fifo_file",
            "read,write,open,getattr",
        ),
    ] {
        crate::lsm::allowed(source, target, class, permissions).map_err(|error| io::Error::other(format!("required SELinux permission {source} -> {target}:{class} {{{permissions}}}: {error}")))?;
    }
    for (source, target, class, permissions) in [
        (
            crate::lsm::DAEMON_CONTEXT,
            domain.context.as_str(),
            "dir",
            "search,read,open,getattr",
        ),
        (
            crate::lsm::DAEMON_CONTEXT,
            domain.context.as_str(),
            "file",
            "read,open,getattr",
        ),
        (
            crate::lsm::DAEMON_CONTEXT,
            domain.context.as_str(),
            "lnk_file",
            "read,getattr",
        ),
        (
            domain.context.as_str(),
            crate::lsm::DAEMON_CONTEXT,
            "process",
            "sigchld",
        ),
        (
            domain.context.as_str(),
            "system_u:system_r:init_t:s0",
            "process",
            "sigchld",
        ),
        (
            domain.context.as_str(),
            crate::lsm::DAEMON_CONTEXT,
            "fifo_file",
            "read,write,open,getattr",
        ),
        (
            domain.context.as_str(),
            crate::lsm::REQUESTER_CONTEXT,
            "file",
            "read,write,append,getattr,ioctl",
        ),
        (
            domain.context.as_str(),
            domain.context.as_str(),
            "process",
            "fork,sigchld,signal,sigkill,sigstop,signull,getcap,getsched",
        ),
    ] {
        crate::lsm::allowed(source, target, class, permissions).map_err(|error| io::Error::other(format!("required SELinux permission {source} -> {target}:{class} {{{permissions}}}: {error}")))?;
    }
    for (source, target, class, permissions) in [
        (
            crate::lsm::REQUESTER_CONTEXT,
            domain.context.as_str(),
            "process",
            "transition,dyntransition,ptrace",
        ),
        (
            domain.context.as_str(),
            crate::lsm::DAEMON_CONTEXT,
            "process",
            "transition,dyntransition,ptrace",
        ),
    ] {
        crate::lsm::forbidden(source, target, class, permissions)?;
    }
    for socket in [
        "sigrund_execution_socket_t",
        "sigrund_context_socket_t",
        "sigrund_anchor_socket_t",
    ] {
        crate::lsm::forbidden(
            &domain.context,
            &format!("system_u:object_r:{socket}:s0"),
            "unix_stream_socket",
            "create,relabelfrom,relabelto",
        )?;
    }
    if fingerprint != domain.policy_sha256 {
        return Err(invalid(
            "loaded policy fingerprint differs from registered policy",
        ));
    }
    guard.check()
}
fn read_current_context(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(value) => Ok(Some(value.trim_end_matches(['\0', '\n']).to_owned())),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOENT | libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn reject_requester_context(context: Option<&str>) -> io::Result<()> {
    if context.and_then(|value| value.split(':').nth(2)) == Some("sigrund_requester_t") {
        return Err(invalid("requester domain cannot manage registrations"));
    }
    Ok(())
}

fn administrator() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(invalid("host administrator required"));
    }
    if unsafe { sigrund_initial_userns() } != 1 {
        return Err(invalid("initial user namespace required"));
    }
    let context = read_current_context(Path::new("/proc/self/attr/current"))?;
    reject_requester_context(context.as_deref())
}
pub fn register(domain: &RegisteredDomain, replace: bool) -> io::Result<()> {
    administrator()?;
    check(domain)?;
    let directory = open_registry(Path::new(REGISTRY), true)?;
    let dir = directory.as_raw_fd();
    let target = registration_name(&domain.id)?;
    let temporary = CString::new(format!(
        ".{}-{}",
        domain.id,
        sigrund_core::crypto::new_uuidv7()
    ))
    .map_err(io::Error::other)?;
    let mut file = open_at(
        &directory,
        &temporary,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    let result = (|| {
        file.write_all(
            toml::to_string(domain)
                .map_err(io::Error::other)?
                .as_bytes(),
        )?;
        file.sync_all()?;
        if replace {
            syscall_result(unsafe {
                libc::renameat(dir, temporary.as_ptr(), dir, target.as_ptr())
            })?;
        } else {
            syscall_result(unsafe {
                libc::linkat(dir, temporary.as_ptr(), dir, target.as_ptr(), 0)
            })?;
            syscall_result(unsafe { libc::unlinkat(dir, temporary.as_ptr(), 0) })?;
        }
        directory.sync_all()
    })();
    if result.is_err() {
        unsafe { libc::unlinkat(dir, temporary.as_ptr(), 0) };
    }
    result
}

fn registration_name(id: &str) -> io::Result<CString> {
    sigrund_core::host::identifier(id).map_err(io::Error::other)?;
    CString::new(format!("{id}.toml")).map_err(io::Error::other)
}

fn open_registration(directory: &File, name: &CStr) -> io::Result<File> {
    secure_file(
        open_at(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?,
        false,
    )
}

fn read_registration(directory: &File, name: &CStr) -> io::Result<RegisteredDomain> {
    let domain = read_descriptor(open_registration(directory, name)?)?;
    if registration_name(&domain.id)?.as_c_str() != name {
        return Err(invalid("registration filename differs from ID"));
    }
    Ok(domain)
}

pub(crate) fn load(id: &str) -> io::Result<RegisteredDomain> {
    let name = registration_name(id)?;
    let directory = open_registry(Path::new(REGISTRY), false)?;
    read_registration(&directory, &name).map_err(|error| {
        io::Error::new(error.kind(), format!("SELinux registration {id}: {error}"))
    })
}

pub fn list() -> io::Result<Vec<RegisteredDomain>> {
    list_at(Path::new(REGISTRY))
}

fn list_at(path: &Path) -> io::Result<Vec<RegisteredDomain>> {
    let (parent, name) = registry_location(path)?;
    let directory = match open_at(&parent, &name, DIRECTORY_FLAGS, 0) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        result => secure_file(result?, true)?,
    };
    let mut domains = Vec::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
        let name = entry?.file_name();
        if Path::new(&name).extension().is_none_or(|ext| ext != "toml") {
            continue;
        }
        let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
        domains.push(read_registration(&directory, &name)?);
    }
    domains.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(domains)
}
pub fn remove(id: &str) -> io::Result<()> {
    administrator()?;
    let name = registration_name(id)?;
    let directory = open_registry(Path::new(REGISTRY), false)?;
    unlink_registration(&directory, &name)
}

fn unlink_registration(directory: &File, name: &CStr) -> io::Result<()> {
    // Revoke the entry even if the daemon would reject its metadata.
    // Flags zero remove a symlink itself and refuse directories.
    syscall_result(unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) })?;
    directory.sync_all()
}
pub fn export(domain: &RegisteredDomain) -> io::Result<serde_json::Value> {
    Ok(
        serde_json::json!({"descriptor":domain,"registration_sha256":domain.sha256().map_err(io::Error::other)?,"policy_sha256":domain.policy_sha256,"description_source":"administrator declaration; not a certified permission summary"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn list_accepts_only_a_missing_registry_leaf() {
        let temporary = tempfile::tempdir().unwrap();
        let missing = Path::new("/etc").join(temporary.path().file_name().unwrap());
        let trusted_etc = fs::metadata("/").is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
            && fs::metadata("/etc").is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
        if trusted_etc {
            assert!(list_at(&missing).unwrap().is_empty());
        } else {
            assert!(list_at(&missing).is_err());
            eprintln!("skipping /etc missing-leaf empty-list assertion: /etc is not UID 0");
        }
        assert!(open_registry(&missing, false).is_err());
        assert!(list_at(&missing.join("registry")).is_err());
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(list_at(&temporary.path().join("registry")).is_err());
    }

    #[test]
    fn registry_rejects_symlinks_writable_and_nonregular_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "test").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let directory = File::open(dir.path()).unwrap();
        assert!(open_registration(&directory, c"link").is_err());
        fs::set_permissions(&target, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(open_registration(&directory, c"target").is_err());
        assert!(secure_file(directory, false).is_err());
    }

    #[test]
    fn revocation_unlinks_unsafe_entries_but_preserves_targets_and_directories() {
        let temporary = tempfile::tempdir().unwrap();
        let target = temporary.path().join("target");
        let link = temporary.path().join("link.toml");
        let writable = temporary.path().join("writable.toml");
        let subdirectory = temporary.path().join("directory.toml");
        fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        fs::write(&writable, "invalid descriptor").unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o666)).unwrap();
        fs::create_dir(&subdirectory).unwrap();
        let directory = File::open(temporary.path()).unwrap();

        unlink_registration(&directory, c"link.toml").unwrap();
        assert!(!link.is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        unlink_registration(&directory, c"writable.toml").unwrap();
        assert!(!writable.exists());
        assert_eq!(
            unlink_registration(&directory, c"writable.toml")
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert!(unlink_registration(&directory, c"directory.toml").is_err());
        assert!(subdirectory.is_dir());
    }

    #[test]
    fn descriptor_reader_stops_at_one_byte_over_the_limit() {
        let mut input = io::repeat(b'x').take((MAX_DESCRIPTOR_SIZE + 10) as u64);
        let error = read_descriptor(&mut input).unwrap_err();
        assert_eq!(error.to_string(), "oversized domain descriptor");
        assert_eq!(input.limit(), 9);
    }
    #[test]
    fn invalid_and_unknown_descriptors_fail_closed() {
        assert!(
            parse(include_bytes!(
                "../../../config/selinux-domain.toml.example"
            ))
            .is_err()
        );
        assert!(parse(&vec![b'x'; 65537]).is_err());
        let source = String::from_utf8(
            include_bytes!("../../../config/selinux-domain.toml.example").to_vec(),
        )
        .unwrap()
        .replace("REPLACE_WITH_CURRENT_POLICY_FINGERPRINT", &"a".repeat(64));
        let domain = parse(source.as_bytes()).unwrap();
        assert!(parse(format!("{source}\nunknown = true\n").as_bytes()).is_err());
        assert_eq!(
            export(&domain).unwrap()["registration_sha256"],
            domain.sha256().unwrap()
        );
    }

    #[test]
    fn requester_context_check_trims_terminators_and_allows_absent_attr() {
        let temporary = tempfile::tempdir().unwrap();
        let missing = temporary.path().join("current");
        let absent = read_current_context(&missing).unwrap();
        assert_eq!(absent, None);
        reject_requester_context(absent.as_deref()).unwrap();

        let attr = temporary.path().join("attr");
        for rejected in [
            "system_u:system_r:sigrund_requester_t:s0\0",
            "system_u:system_r:sigrund_requester_t:s0\n",
            "system_u:system_r:sigrund_requester_t\0",
            "system_u:system_r:sigrund_requester_t\n",
        ] {
            fs::write(&attr, rejected).unwrap();
            let context = read_current_context(&attr).unwrap();
            assert!(reject_requester_context(context.as_deref()).is_err());
        }
        for allowed in [
            "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\0",
            "unconfined\n",
            "",
        ] {
            fs::write(&attr, allowed).unwrap();
            let context = read_current_context(&attr).unwrap();
            reject_requester_context(context.as_deref()).unwrap();
        }
    }

    #[test]
    fn active_booleans_reject_empty_non_selinuxfs_directory_and_symlinks() {
        let temporary = tempfile::tempdir().unwrap();
        let error = read_active_booleans(temporary.path()).unwrap_err();
        assert_eq!(error.to_string(), "expected genuine selinuxfs");
        let link = temporary.path().join("booleans-link");
        std::os::unix::fs::symlink(temporary.path(), &link).unwrap();
        assert!(read_active_booleans(&link).is_err());
    }
}
