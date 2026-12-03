//! Image evidence for the first pass of a process marker scan.
use std::{
    io,
    path::{Path, PathBuf},
};

pub(super) fn under(image: &Path, root: &Path) -> Option<bool> {
    if !image.is_absolute() || !root.is_absolute() {
        return None;
    }
    let resolved_image = crate::identity::normalized(image);
    let resolved_root = crate::identity::normalized(root);
    if let (Ok(image), Ok(root)) = (&resolved_image, &resolved_root) {
        return Some(image.starts_with(root));
    }
    // A container can report an image absent on the host. A lexical match
    // cannot confirm identity, and an existing parent may be a junction or
    // symlink. Exclude only if the paths still differ after resolving it.
    if !outside(image, root)? {
        return None;
    }
    let image = resolve_existing_parent(image, resolved_image)?;
    let root = resolve_existing_parent(root, resolved_root)?;
    outside(&image, &root)?.then_some(false)
}

fn resolve_existing_parent(path: &Path, result: io::Result<PathBuf>) -> Option<PathBuf> {
    let mut result = result;
    for parent in path.ancestors() {
        match result {
            Ok(resolved) => return Some(resolved.join(path.strip_prefix(parent).ok()?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                result = crate::identity::normalized(parent.parent()?);
            }
            Err(_) => return None,
        }
    }
    None
}

#[cfg(not(windows))]
fn outside(image: &Path, root: &Path) -> Option<bool> {
    use std::path::Component;
    if image
        .components()
        .chain(root.components())
        .any(|c| c == Component::ParentDir)
    {
        return None;
    }
    Some(!image.starts_with(root))
}

#[cfg(windows)]
fn outside(image: &Path, root: &Path) -> Option<bool> {
    let image = parts(image)?;
    let root = parts(root)?;
    for (left, right) in image.iter().zip(&root) {
        if left.eq_ignore_ascii_case(right) {
            continue;
        }
        // Different spellings can still name the same component through an
        // 8.3 alias or the filesystem's Unicode case tables.
        if left.contains('~') || right.contains('~') || !left.is_ascii() || !right.is_ascii() {
            return None;
        }
        return Some(true);
    }
    Some(image.len() < root.len())
}

#[cfg(windows)]
fn parts(path: &Path) -> Option<Vec<&str>> {
    use std::path::{Component, Prefix};
    let mut components = path.components();
    let Component::Prefix(prefix) = components.next()? else {
        return None;
    };
    let mut parts = match prefix.kind() {
        Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {
            let drive = prefix.as_os_str().to_str()?;
            vec![drive.strip_prefix(r"\\?\").unwrap_or(drive)]
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share)
            if !server.is_empty() && !share.is_empty() =>
        {
            vec![r"\\", server.to_str()?, share.to_str()?]
        }
        _ => return None,
    };
    if components.next()? != Component::RootDir {
        return None;
    }
    for component in components {
        let Component::Normal(name) = component else {
            return None;
        };
        let name = name.to_str()?;
        // Win32 trimming can alias a different spelling.
        if name.contains([':', '/']) || name.ends_with([' ', '.']) {
            return None;
        }
        parts.push(name);
    }
    Some(parts)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn unc_spellings_compare_by_component_and_ambiguous_names_stay_unknown() {
        let root = Path::new(r"\\?\UNC\Server\Share\Cores");
        assert_eq!(
            outside(Path::new(r"\\SERVER\share\cores\core.exe"), root),
            Some(false)
        );
        assert_eq!(
            outside(Path::new(r"\\server\share\cores-old\core.exe"), root),
            Some(true)
        );
        assert_eq!(
            outside(Path::new(r"\\server\share\CORES~1\core.exe"), root),
            None
        );
        for image in [
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{unknown}\core.exe",
            r"C:core.exe",
            r"\\server\share\other\..\cores\core.exe",
        ] {
            assert_eq!(outside(Path::new(image), root), None);
        }
    }
}

#[cfg(all(test, unix))]
#[test]
fn missing_image_under_an_alias_of_the_marker_directory_stays_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let cores = dir.path().join("cores");
    let alias = dir.path().join("alias");
    std::fs::create_dir(&cores).unwrap();
    std::os::unix::fs::symlink(&cores, &alias).unwrap();
    assert_eq!(under(&alias.join("missing"), &cores), None);
}
