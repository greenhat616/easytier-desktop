//! Deterministic safeguards for replacement of a service's allow list.
use etd_contract::{AllowEntry, Role, v1::os_principal::Id};

#[derive(Clone, Copy)]
pub(super) enum Platform {
    Windows,
    Linux,
    Macos,
}

impl Platform {
    pub(super) fn native() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}

const NO_ADMIN: &str = "The allow list must retain at least one administrator";
const SEED_ADMIN: &str = "The built-in administrator entries must retain Administrator access";
const BROAD_ROLE: &str = "All-users principals can only have Viewer access";

fn principal(entry: &AllowEntry) -> Option<&Id> {
    entry.principal.as_ref()?.id.as_ref()
}

/// Every occurrence of the required principal must retain Admin, and at
/// least one occurrence must be present.
fn required_admin(entries: &[AllowEntry], matches: impl Fn(&Id) -> bool) -> bool {
    let mut rows = entries
        .iter()
        .filter(|entry| principal(entry).is_some_and(&matches));
    rows.next().is_some_and(|entry| entry.role() == Role::Admin)
        && rows.all(|entry| entry.role() == Role::Admin)
}

fn broad_principal(platform: Platform, id: &Id) -> bool {
    match (platform, id) {
        (Platform::Windows, Id::WindowsUserSid(sid) | Id::WindowsGroupSid(sid)) => {
            ["S-1-1-0", "S-1-5-11", "S-1-5-32-545"]
                .iter()
                .any(|broad| sid.eq_ignore_ascii_case(broad))
        }
        // macOS has a built-in everyone group. Linux group IDs are local
        // assignments, not a portable all-users identity.
        (Platform::Macos, Id::UnixGid(12)) => true,
        _ => false,
    }
}

/// Runs before the ledger commit or listener ACL publication. Platform is
/// the host build's OS, not an identity or field claimed by the client.
pub(super) fn validate(platform: Platform, entries: &[AllowEntry]) -> Result<(), &'static str> {
    if !entries.iter().any(|entry| entry.role() == Role::Admin) {
        return Err(NO_ADMIN);
    }
    let seeds_retained = match platform {
        Platform::Windows => {
            required_admin(
                entries,
                |id| matches!(id, Id::WindowsUserSid(sid) if sid.eq_ignore_ascii_case("S-1-5-18")),
            ) && required_admin(
                entries,
                |id| matches!(id, Id::WindowsGroupSid(sid) if sid.eq_ignore_ascii_case("S-1-5-32-544")),
            )
        }
        Platform::Linux | Platform::Macos => {
            required_admin(entries, |id| matches!(id, Id::UnixUid(0)))
        }
    };
    if !seeds_retained {
        return Err(SEED_ADMIN);
    }
    if entries.iter().any(|entry| {
        matches!(entry.role(), Role::Control | Role::Admin)
            && principal(entry).is_some_and(|id| broad_principal(platform, id))
    }) {
        return Err(BROAD_ROLE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_contract::v1::OsPrincipal;

    fn entry(id: Id, role: Role) -> AllowEntry {
        AllowEntry {
            principal: Some(OsPrincipal { id: Some(id) }),
            role: role as i32,
            ..Default::default()
        }
    }

    fn windows_seeds() -> Vec<AllowEntry> {
        vec![
            entry(Id::WindowsUserSid("s-1-5-18".into()), Role::Admin),
            entry(Id::WindowsGroupSid("s-1-5-32-544".into()), Role::Admin),
        ]
    }

    #[test]
    fn empty_or_adminless_lists_are_refused() {
        for platform in [Platform::Windows, Platform::Linux, Platform::Macos] {
            assert_eq!(validate(platform, &[]), Err(NO_ADMIN));
            assert_eq!(
                validate(platform, &[entry(Id::UnixUid(0), Role::Control)]),
                Err(NO_ADMIN)
            );
        }
    }

    #[test]
    fn windows_seed_kind_and_role_are_required_case_insensitively() {
        let seeds = windows_seeds();
        assert_eq!(validate(Platform::Windows, &seeds), Ok(()));
        for index in 0..seeds.len() {
            let mut missing = seeds.clone();
            missing.remove(index);
            assert_eq!(validate(Platform::Windows, &missing), Err(SEED_ADMIN));

            let mut demoted = seeds.clone();
            demoted[index].role = Role::Viewer as i32;
            assert_eq!(validate(Platform::Windows, &demoted), Err(SEED_ADMIN));
            demoted.push(seeds[index].clone());
            assert_eq!(validate(Platform::Windows, &demoted), Err(SEED_ADMIN));
        }
        let mut wrong_kind = seeds.clone();
        wrong_kind[1] = entry(Id::WindowsUserSid("S-1-5-32-544".into()), Role::Admin);
        assert_eq!(validate(Platform::Windows, &wrong_kind), Err(SEED_ADMIN));
    }

    #[test]
    fn unix_root_is_required_even_with_another_admin() {
        for platform in [Platform::Linux, Platform::Macos] {
            let other = entry(Id::UnixUid(1000), Role::Admin);
            let root = entry(Id::UnixUid(0), Role::Admin);
            assert_eq!(
                validate(platform, std::slice::from_ref(&other)),
                Err(SEED_ADMIN)
            );
            assert_eq!(
                validate(
                    platform,
                    &[other.clone(), entry(Id::UnixUid(0), Role::Control)]
                ),
                Err(SEED_ADMIN)
            );
            assert_eq!(validate(platform, &[other, root]), Ok(()));
        }
    }

    #[test]
    fn windows_all_users_principals_can_only_view() {
        for sid in ["s-1-1-0", "S-1-5-11", "s-1-5-32-545"] {
            for id in [
                Id::WindowsUserSid(sid.into()),
                Id::WindowsGroupSid(sid.into()),
            ] {
                for role in [Role::Viewer, Role::Control, Role::Admin] {
                    let mut entries = windows_seeds();
                    entries.push(entry(id.clone(), role));
                    let expected = if role == Role::Viewer {
                        Ok(())
                    } else {
                        Err(BROAD_ROLE)
                    };
                    assert_eq!(validate(Platform::Windows, &entries), expected);
                }
            }
        }
        let mut ordinary = windows_seeds();
        ordinary.push(entry(
            Id::WindowsGroupSid("S-1-5-21-1-2-3-1000".into()),
            Role::Control,
        ));
        assert_eq!(validate(Platform::Windows, &ordinary), Ok(()));
    }

    #[test]
    fn macos_everyone_is_view_only_but_linux_group_ids_are_local() {
        for role in [Role::Viewer, Role::Control, Role::Admin] {
            let entries = [
                entry(Id::UnixUid(0), Role::Admin),
                entry(Id::UnixGid(12), role),
            ];
            let expected = if role == Role::Viewer {
                Ok(())
            } else {
                Err(BROAD_ROLE)
            };
            assert_eq!(validate(Platform::Macos, &entries), expected);
            assert_eq!(validate(Platform::Linux, &entries), Ok(()));
        }
        let ordinary = [
            entry(Id::UnixUid(0), Role::Admin),
            entry(Id::UnixGid(900), Role::Control),
        ];
        assert_eq!(validate(Platform::Macos, &ordinary), Ok(()));
    }
}
