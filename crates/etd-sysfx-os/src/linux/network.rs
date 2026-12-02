use super::*;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

const IP: &str = "ip";
#[derive(Deserialize)]
struct Address {
    local: IpAddr,
    prefixlen: u8,
}
#[derive(Deserialize)]
struct Link {
    ifname: String,
    ifindex: u32,
    flags: Vec<String>,
    addr_info: Vec<Address>,
}

pub(super) fn key(name: &str) -> ObjectKey {
    ObjectKey::Interface {
        name: Some(name.to_owned()),
        guid: None,
    }
}
pub(super) async fn links() -> io::Result<Vec<InterfaceInfo>> {
    let boot = blocking(boot).await?;
    let links: Vec<Link> =
        serde_json::from_str(&run(IP, &["-j", "address", "show"]).await?).map_err(other)?;
    Ok(links
        .into_iter()
        .map(|l| InterfaceInfo {
            name: l.ifname,
            credential: Credential::UnixInterface {
                index: l.ifindex,
                boot: boot.clone(),
            },
            addresses: l
                .addr_info
                .into_iter()
                .map(|a| (a.local, a.prefixlen))
                .collect(),
            up: l.flags.iter().any(|f| f == "UP"),
        })
        .collect())
}
pub(super) async fn routes() -> io::Result<Vec<Value>> {
    let mut all = Vec::new();
    for family in ["-4", "-6"] {
        for route in rows(&json(IP, &["-j", family, "route", "show", "table", "all"]).await?)? {
            let mut route = route.clone();
            route["family"] = family.into();
            all.push(route);
        }
    }
    Ok(all)
}
pub(super) fn via(route: &Value, name: &str) -> bool {
    route["dev"] == name
        || route["nexthops"]
            .as_array()
            .is_some_and(|hops| hops.iter().any(|h| h["dev"] == name))
}
pub(super) async fn delete(index: u32) -> io::Result<Reclaimed> {
    // Verify type before handing RTM_DELLINK the already credential-checked
    // index. The kernel never resolves the human-readable name for deletion.
    let dump = json(IP, &["-j", "-d", "link", "show"]).await?;
    let Some(link) = rows(&dump)?.iter().find(|l| l["ifindex"] == index) else {
        return Ok(Reclaimed::AlreadyAbsent);
    };
    if link["linkinfo"]["info_kind"] != "tun" || link["linkinfo"]["info_data"]["type"] != "tun" {
        return Err(other("link is not a Linux TUN"));
    }
    let (conn, handle, _) = rtnetlink::new_connection()?;
    tokio::spawn(conn);
    match handle.link().del(index).execute().await {
        Ok(()) => Ok(Reclaimed::Removed),
        Err(rtnetlink::Error::NetlinkError(e))
            if e.code.is_some_and(|n| n.get() == -libc::ENODEV) =>
        {
            Ok(Reclaimed::AlreadyAbsent)
        }
        Err(e) => Err(other(e)),
    }
}

// /proc/net/tcp{,6} encodes each 32-bit address word in native byte order.
fn endpoint(raw: &str) -> io::Result<SocketAddr> {
    let (addr, port) = raw
        .split_once(':')
        .ok_or_else(|| other("invalid TCP endpoint"))?;
    let mut octets = Vec::new();
    for word in addr.as_bytes().as_chunks::<8>().0 {
        octets.extend(
            u32::from_str_radix(std::str::from_utf8(word).map_err(other)?, 16)
                .map_err(other)?
                .to_ne_bytes(),
        );
    }
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(octets).map_err(|_| other("invalid IPv4"))?,
        )),
        32 => IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(octets).map_err(|_| other("invalid IPv6"))?,
        )),
        _ => return Err(other("invalid TCP address")),
    };
    Ok(SocketAddr::new(
        ip,
        u16::from_str_radix(port, 16).map_err(other)?,
    ))
}

fn listener_matches(
    bound: SocketAddr,
    requested: SocketAddr,
    include_wildcard: bool,
) -> io::Result<bool> {
    if bound.port() != requested.port() {
        return Ok(false);
    }
    let bound_ip = bound.ip().to_canonical();
    let requested_ip = requested.ip().to_canonical();
    if bound_ip == requested_ip {
        return Ok(true);
    }
    if bound_ip.is_unspecified() && (bound.is_ipv6() || requested_ip.is_ipv4()) {
        if !include_wildcard {
            return Err(other("wildcard listener on management port"));
        }
        return Ok(true);
    }
    Ok(false)
}

fn sockets(address: SocketAddr, include_wildcard: bool) -> io::Result<BTreeSet<u64>> {
    let mut inodes = BTreeSet::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let table = match fs::read_to_string(path) {
            Err(e) if path.ends_with('6') && e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        for row in table.lines().skip(1) {
            let cols: Vec<_> = row.split_whitespace().collect();
            if cols.len() < 10 {
                return Err(other("short /proc TCP row"));
            }
            if cols[3] != "0A" {
                continue;
            }
            let bound = endpoint(cols[1])?;
            if listener_matches(bound, address, include_wildcard)? {
                inodes.insert(cols[9].parse().map_err(other)?);
            }
        }
    }
    Ok(inodes)
}

// Pin each process directory during the descriptor scan. Its procfs magic
// links continue to refer to that process even if a numeric PID is recycled.
struct Owner {
    pid: u32,
    proc_dir: fs::File,
    sockets: BTreeSet<u64>,
}
fn owners(inodes: &BTreeSet<u64>) -> io::Result<Vec<Owner>> {
    use std::os::fd::AsRawFd;
    let targets: BTreeMap<_, _> = inodes
        .iter()
        .map(|i| (PathBuf::from(format!("socket:[{i}]")), *i))
        .collect();
    let mut seen = BTreeSet::new();
    let mut owners = Vec::new();
    for p in fs::read_dir("/proc")? {
        let p = p?;
        let Some(pid) = p.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let proc_dir = match fs::File::open(p.path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            r => r?,
        };
        let fds = match fs::read_dir(format!("/proc/self/fd/{}/fd", proc_dir.as_raw_fd())) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e)
                if e.kind() == io::ErrorKind::PermissionDenied
                    && !nix::unistd::Uid::effective().is_root() =>
            {
                continue;
            }
            r => r?,
        };
        let mut held = BTreeSet::new();
        for fd in fds {
            let dest = match fs::read_link(fd?.path()) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::PermissionDenied
                        && !nix::unistd::Uid::effective().is_root() =>
                {
                    continue;
                }
                r => r?,
            };
            if let Some(index) = targets.get(&dest) {
                seen.insert(*index);
                held.insert(*index);
            }
        }
        if !held.is_empty() {
            owners.push(Owner {
                pid,
                proc_dir,
                sockets: held,
            });
        }
    }
    if &seen != inodes {
        return Err(other("listener owner is not visible"));
    }
    Ok(owners)
}
pub(super) fn listener(address: SocketAddr) -> io::Result<Option<ListenerInfo>> {
    let inodes = sockets(address, false)?;
    if inodes.is_empty() {
        return Ok(None);
    }
    if inodes.len() != 1 {
        return Err(other("multiple listening sockets"));
    }
    let owners = owners(&inodes)?;
    if owners.len() != 1 || sockets(address, false)? != inodes {
        return Err(other("listener ownership indeterminate"));
    }
    Ok(Some(ListenerInfo {
        address,
        pid: owners[0].pid,
    }))
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ListenerImage {
    pub pid: u32,
    pub euid: u32,
    pub exe: PathBuf,
    pub protected: bool,
    proc_inode: u64,
    image_device: u64,
    image_inode: u64,
    sockets: BTreeSet<u64>,
}
pub(super) fn listener_images(
    port: u16,
    store: &std::path::Path,
    core_uid: u32,
) -> io::Result<Vec<ListenerImage>> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let snapshot = || -> io::Result<_> {
        let mut inodes = sockets((Ipv4Addr::LOCALHOST, port).into(), true)?;
        inodes.extend(sockets((Ipv6Addr::LOCALHOST, port).into(), true)?);
        Ok(inodes)
    };
    let inodes = snapshot()?;
    if inodes.is_empty() {
        return Ok(Vec::new());
    }
    let root = store.canonicalize()?;
    let mut images = Vec::new();
    for owner in owners(&inodes)? {
        let proc_path = PathBuf::from(format!("/proc/self/fd/{}", owner.proc_dir.as_raw_fd()));
        let status = fs::read_to_string(proc_path.join("status"))?;
        let euid = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|uids| uids.split_whitespace().nth(1))
            .ok_or_else(|| other("missing effective uid in process status"))?
            .parse::<u32>()
            .map_err(other)?;
        // Pin the running image and compare (device,inode) at its canonical
        // store path. argv[0], comm and the executable basename are irrelevant.
        let image = fs::File::open(proc_path.join("exe"))?;
        let exe = fs::read_link(format!("/proc/self/fd/{}", image.as_raw_fd()))?;
        let running = image.metadata()?;
        let protected = euid == core_uid && exe.starts_with(&root);
        if protected {
            let path = exe.canonicalize()?;
            let named = fs::metadata(&path)?;
            if !path.starts_with(&root)
                || (named.dev(), named.ino()) != (running.dev(), running.ino())
            {
                return Err(other("core store path no longer names the listening image"));
            }
        }
        images.push(ListenerImage {
            pid: owner.pid,
            euid,
            exe,
            protected,
            proc_inode: owner.proc_dir.metadata()?.ino(),
            image_device: running.dev(),
            image_inode: running.ino(),
            sockets: owner.sockets,
        });
    }
    if snapshot()? != inodes {
        return Err(other("listening sockets changed during image lookup"));
    }
    images.sort_unstable_by_key(|image| image.pid);
    Ok(images)
}

pub(super) fn tun_names(pid: u32) -> io::Result<Vec<String>> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fdinfo"))? {
        let data = match fs::read_to_string(entry?.path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        names.extend(
            data.lines()
                .filter_map(|line| line.strip_prefix("iff:"))
                .map(|n| n.trim().to_owned()),
        );
    }
    Ok(names.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn listener_lookup_matches_both_spellings_and_rejects_ambiguous_wildcards() {
        let native = "127.0.0.1:9842".parse().unwrap();
        let mapped = "[::ffff:127.0.0.1]:9842".parse().unwrap();
        assert!(listener_matches(native, mapped, false).unwrap());
        assert!(listener_matches(mapped, native, false).unwrap());
        assert!(
            !listener_matches(native, "[::ffff:127.0.0.1]:9843".parse().unwrap(), false).unwrap()
        );
        let wildcard = "0.0.0.0:9842".parse().unwrap();
        assert!(listener_matches(wildcard, mapped, false).is_err());
        assert!(listener_matches(wildcard, mapped, true).unwrap());
    }
}
