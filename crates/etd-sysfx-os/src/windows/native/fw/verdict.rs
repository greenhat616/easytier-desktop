//! Whether the 2.27 rule layout reads this Windows build's firewall store
//! (doc#27 section 3.2): what is read from each rule, the registry value it
//! is compared with, the six counts and the verdict. No system call here.

/// FW_RULE_STATUS_OK ([MS-FASP] 2.2.25).
pub(super) const STATUS_OK: u32 = 0x0001_0000;
/// The rule is in force; the service ignored a part of it that this schema
/// version does not describe. Windows ships rules in this state.
pub(super) const STATUS_PARTIALLY_IGNORED: u32 = 0x0002_0000;
/// FW_RULE_STATUS_IGNORED and the parsing, semantic and run-time error
/// classes: every documented class that is not usable.
const STATUS_UNUSABLE_CLASSES: u32 = 0x003C_0000;
/// How many readable rules must have a comparable registry value, when
/// there are that many readable rules.
const MIN_COMPARABLE: usize = 20;

/// What a rule's status says about its fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    /// OK or partially ignored: the fields can be relied on.
    Usable,
    /// A documented status of a rule the service does not apply.
    Unusable,
    /// Not a value [MS-FASP] lists: counted as evidence against the layout.
    Unknown,
}

pub(super) fn class(status: u32) -> Class {
    let high = status & 0xFFFF_0000;
    match status {
        STATUS_OK | STATUS_PARTIALLY_IGNORED => Class::Usable,
        _ if high != 0 && high & !STATUS_UNUSABLE_CLASSES == 0 => Class::Unusable,
        _ => Class::Unknown,
    }
}

/// One string field of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Field {
    Null,
    Text(String),
    /// Longer than the bound, or not UTF-16.
    Bad,
}
impl Field {
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            _ => None,
        }
    }
    fn bad(&self) -> bool {
        matches!(self, Self::Bad)
    }
}

/// What is read from one enumerated rule, whatever its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Seen {
    pub status: u32,
    pub id: Field,
    pub name: Field,
    pub group: Field,
    pub application: Field,
    pub direction: i32,
    /// The rule has a package id or a local user owner: a rule a user can
    /// create without administrator rights by installing a package.
    pub scoped: bool,
}
impl Seen {
    pub fn usable(&self) -> bool {
        class(self.status) == Class::Usable
    }
    /// A non-empty id, a direction of in or out, and no damaged string.
    pub fn readable(&self) -> bool {
        self.id.text().is_some_and(|id| !id.is_empty())
            && matches!(self.direction, 1 | 2)
            && !self.name.bad()
            && !self.group.bad()
            && !self.application.bad()
    }
}

/// The fields of a `FirewallRules` registry value that are compared with
/// the enumerated rule of the same id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct StoredRule {
    pub direction: Option<String>,
    pub name: Option<String>,
    pub group: Option<String>,
    pub application: Option<String>,
    /// Carries `AppPkgId=` or `LUOwn=`.
    pub scoped: bool,
}

/// Every token of the rule grammar ([MS-GPFAS] 2.2.2.1). A value with any
/// other token is not compared: what it means is not known here.
const KNOWN_KEYS: &[&str] = &[
    "action",
    "dir",
    "profile",
    "protocol",
    "lport",
    "rport",
    "lport2_10",
    "rport2_10",
    "security",
    "security2_9",
    "security2",
    "if",
    "iftype",
    "app",
    "svc",
    "la4",
    "ra4",
    "la6",
    "ra6",
    "name",
    "desc",
    "embedctxt",
    "edge",
    "defer",
    "lsm",
    "active",
    "icmp4",
    "icmp6",
    "platform",
    "rmauth",
    "ruauth",
    "authbypassout",
    "skipver",
    "lom",
    "platform2",
    "pcross",
    "luauth",
    "ra42",
    "ra62",
    "luown",
    "apppkgid",
    "lport2_20",
    "ttk",
    "ttk2_22",
    "ttk2_27",
    "ttk2_28",
    "luauth2_24",
    "nnm",
    "securityrealmid",
];

/// A registry rule string, `v2.30|Action=Allow|Dir=In|Name=x|`: `None` when
/// it is not comparable (not of that form, an unknown token, or one of the
/// compared tokens twice). Not comparable is never a disagreement.
pub(super) fn parse(text: &str) -> Option<StoredRule> {
    let mut parts = text.split('|');
    let version = parts.next()?.strip_prefix('v')?;
    let (major, minor) = version.split_once('.')?;
    let number = |s: &str| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit());
    if !number(major) || !number(minor) {
        return None;
    }
    let fields: Vec<&str> = parts.collect();
    // Every field ends with a pipe, so the split ends with an empty piece.
    let (last, fields) = fields.split_last()?;
    if !last.is_empty() || fields.is_empty() {
        return None;
    }
    let mut rule = StoredRule::default();
    for field in fields {
        let (key, value) = field.split_once('=')?;
        let key = key.to_ascii_lowercase();
        if !KNOWN_KEYS.contains(&key.as_str()) {
            return None;
        }
        let slot = match key.as_str() {
            "dir" => &mut rule.direction,
            "name" => &mut rule.name,
            "embedctxt" => &mut rule.group,
            "app" => &mut rule.application,
            "apppkgid" | "luown" => {
                rule.scoped = true;
                continue;
            }
            _ => continue,
        };
        if slot.replace(value.to_owned()).is_some() {
            return None;
        }
    }
    Some(rule)
}

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Whether a readable rule and the registry value of its id say the same
/// direction, name, group and application. An absent token is an empty
/// field.
pub(super) fn agrees(rule: &Seen, stored: &StoredRule) -> bool {
    let direction = match stored.direction.as_deref() {
        Some(d) if same(d, "in") => 1,
        Some(d) if same(d, "out") => 2,
        _ => 0,
    };
    let text = |field: &Field, stored: &Option<String>| {
        same(field.text().unwrap_or(""), stored.as_deref().unwrap_or(""))
    };
    rule.direction == direction
        && text(&rule.name, &stored.name)
        && text(&rule.group, &stored.group)
        && text(&rule.application, &stored.application)
}

/// The evidence, over the rules that are not scoped to a package or user.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Rules counted.
    pub total: usize,
    /// Of them, with a status outside the documented values.
    pub unknown: usize,
    /// With a usable status.
    pub usable: usize,
    /// Usable and readable.
    pub readable: usize,
    /// Readable with a comparable registry value of the same id.
    pub comparable: usize,
    /// Comparable and agreeing with it.
    pub agreeing: usize,
}
impl std::fmt::Display for Counts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "T={} X={} U={} R={} C={} A={}",
            self.total, self.unknown, self.usable, self.readable, self.comparable, self.agreeing
        )
    }
}

/// Count `rules` against the registry: `stored(id)` is the text of the
/// value named `id`, if it exists and is a string.
pub(super) fn count(rules: &[Seen], stored: impl Fn(&str) -> Option<String>) -> Counts {
    let mut c = Counts::default();
    for rule in rules.iter().filter(|r| !r.scoped) {
        c.total += 1;
        match class(rule.status) {
            Class::Unknown => c.unknown += 1,
            Class::Unusable => {}
            Class::Usable => {
                c.usable += 1;
                if !rule.readable() {
                    continue;
                }
                c.readable += 1;
                let Some(found) = rule.id.text().and_then(&stored).and_then(|t| parse(&t)) else {
                    continue;
                };
                if found.scoped {
                    continue;
                }
                c.comparable += 1;
                if agrees(rule, &found) {
                    c.agreeing += 1;
                }
            }
        }
    }
    c
}

/// What the evidence says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Verdict {
    Accepted,
    /// The layout does not read this build's rules; why.
    Unreadable(&'static str),
    /// Nothing to judge by: not a verdict, never cached.
    Insufficient,
}

/// `listed`: how many rules the enumeration returned, before any exclusion.
/// `stored`: how many values the registry key holds.
pub(super) fn verdict(listed: usize, stored: usize, c: &Counts) -> Verdict {
    if listed == 0 && stored == 0 {
        // Two sources agree the store is empty: nothing to misread.
        return Verdict::Accepted;
    }
    if c.total == 0 {
        return Verdict::Insufficient;
    }
    // Every ratio below has a non-zero denominator when it is computed.
    if c.unknown * 10 > c.total {
        Verdict::Unreadable("too many rules with an undocumented status")
    } else if c.usable == 0 {
        Verdict::Unreadable("no rule with a usable status")
    } else if c.readable * 10 < c.usable * 9 {
        Verdict::Unreadable("too many usable rules whose fields cannot be read")
    } else if c.comparable < c.readable.min(MIN_COMPARABLE) {
        Verdict::Unreadable("too few rules to compare with the registry")
    } else if c.agreeing * 10 < c.comparable * 9 {
        Verdict::Unreadable("the rules read disagree with the registry")
    } else {
        Verdict::Accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, name: &str, status: u32) -> Seen {
        Seen {
            status,
            id: Field::Text(id.into()),
            name: Field::Text(name.into()),
            group: Field::Null,
            application: Field::Null,
            direction: 1,
            scoped: false,
        }
    }
    fn value(name: &str) -> String {
        format!("v2.30|Action=Allow|Active=TRUE|Dir=In|Name={name}|")
    }
    /// `n` rules that agree with their registry values.
    fn good(n: usize) -> Vec<Seen> {
        (0..n)
            .map(|i| rule(&format!("r{i}"), &format!("n{i}"), STATUS_OK))
            .collect()
    }
    fn registry(rules: &[Seen]) -> impl Fn(&str) -> Option<String> {
        let rules = rules.to_vec();
        move |id| {
            rules
                .iter()
                .find(|r| r.id.text() == Some(id))
                .map(|r| value(r.name.text().unwrap_or("")))
        }
    }
    fn judged(rules: &[Seen], stored: impl Fn(&str) -> Option<String>) -> (Counts, Verdict) {
        let c = count(rules, stored);
        (c, verdict(rules.len(), rules.len(), &c))
    }

    #[test]
    fn status_classes() {
        assert_eq!(class(STATUS_OK), Class::Usable);
        assert_eq!(class(STATUS_PARTIALLY_IGNORED), Class::Usable);
        for s in [
            0x0004_0000,
            0x0008_0000,
            0x0008_0003,
            0x0010_0001,
            0x0020_0000,
            0x0018_0000,
        ] {
            assert_eq!(class(s), Class::Unusable, "{s:#x}");
        }
        for s in [
            0,
            7,
            0x0001_0001,
            0x0002_0001,
            0x0040_0000,
            0x1234_0000,
            u32::MAX,
        ] {
            assert_eq!(class(s), Class::Unknown, "{s:#x}");
        }
    }

    #[test]
    fn registry_strings() {
        let r = parse(r"v2.31|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|App=C:\a b\c.exe|Name=@FirewallAPI.dll,-28502|Desc=d|EmbedCtxt=g|").unwrap();
        assert_eq!(r.direction.as_deref(), Some("Out"));
        assert_eq!(r.name.as_deref(), Some("@FirewallAPI.dll,-28502"));
        assert_eq!(r.group.as_deref(), Some("g"));
        assert_eq!(r.application.as_deref(), Some(r"C:\a b\c.exe"));
        assert!(!r.scoped);
        assert!(parse("v2.31|Dir=In|LUOwn=S-1-5-21-1|").unwrap().scoped);
        assert!(parse("v2.31|Dir=In|AppPkgId=S-1-15-2-1|").unwrap().scoped);
        // Repeatable tokens that are not compared may repeat.
        assert!(parse("v2.0|Dir=In|LPort=1|LPort=2|Name=x|").is_some());
        for bad in [
            "",
            "Dir=In|",
            "v2|Dir=In|",
            "v2.x|Dir=In|",
            "v2.31|",
            "v2.31|Dir=In",
            "v2.31|Dir=In|Name=a|b|",
            "v2.31|Dir=In|Name=a|Name=b|",
            "v2.31|Dir=In|Future=1|",
            "v2.31|Dir=In||",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    /// U-1: every rule OK and agreeing.
    #[test]
    fn a_store_that_reads_well_is_accepted() {
        let rules = good(300);
        let (c, v) = judged(&rules, registry(&rules));
        assert_eq!(c.to_string(), "T=300 X=0 U=300 R=300 C=300 A=300");
        assert_eq!(v, Verdict::Accepted);
    }

    /// U-2: the failure of msg#2320. Partially ignored rules are usable.
    #[test]
    fn partially_ignored_rules_do_not_fail_the_check() {
        let mut rules = good(300);
        rules[7].status = STATUS_PARTIALLY_IGNORED;
        rules[8].status = 0x0004_0000;
        let (c, v) = judged(&rules, registry(&rules));
        assert_eq!(c.to_string(), "T=300 X=0 U=299 R=299 C=299 A=299");
        assert_eq!(v, Verdict::Accepted);
    }

    /// U-3: a status no document lists is evidence against the layout.
    #[test]
    fn undocumented_statuses_fail_above_a_tenth() {
        let mut rules = good(100);
        for r in &mut rules[..10] {
            r.status = 0x1234_5678;
        }
        assert_eq!(judged(&rules, registry(&rules)).1, Verdict::Accepted);
        rules[10].status = 0;
        let (c, v) = judged(&rules, registry(&rules));
        assert_eq!((c.total, c.unknown), (100, 11));
        assert!(matches!(v, Verdict::Unreadable(_)));
        // Every status unknown: nothing usable, still a verdict (opus M1).
        let all: Vec<Seen> = good(50)
            .into_iter()
            .map(|r| Seen { status: 1, ..r })
            .collect();
        assert!(matches!(
            judged(&all, registry(&all)).1,
            Verdict::Unreadable(_)
        ));
    }

    /// U-4: an empty store, and no ratio over zero.
    #[test]
    fn an_empty_store_needs_both_sources_to_agree() {
        let none = Counts::default();
        assert_eq!(verdict(0, 0, &none), Verdict::Accepted);
        // The list is empty but the key is not.
        assert_eq!(verdict(0, 12, &none), Verdict::Insufficient);
        // Every rule was excluded.
        let scoped: Vec<Seen> = good(40)
            .into_iter()
            .map(|r| Seen { scoped: true, ..r })
            .collect();
        let c = count(&scoped, registry(&scoped));
        assert_eq!(c, none);
        assert_eq!(verdict(40, 40, &c), Verdict::Insufficient);
        // No usable rule among counted ones.
        let ignored: Vec<Seen> = good(5)
            .into_iter()
            .map(|r| Seen {
                status: 0x0004_0000,
                ..r
            })
            .collect();
        assert!(matches!(
            judged(&ignored, registry(&ignored)).1,
            Verdict::Unreadable(_)
        ));
    }

    /// U-5: usable rules whose fields cannot be read.
    #[test]
    fn unreadable_fields_fail_below_nine_tenths() {
        let mut rules = good(100);
        for r in &mut rules[..10] {
            r.name = Field::Bad;
        }
        assert_eq!(judged(&rules, registry(&rules)).1, Verdict::Accepted);
        rules[10].direction = 7;
        let (c, v) = judged(&rules, registry(&rules));
        assert_eq!((c.usable, c.readable), (100, 89));
        assert!(matches!(v, Verdict::Unreadable(_)));
        for damage in [
            |r: &mut Seen| r.id = Field::Null,
            |r: &mut Seen| r.id = Field::Text(String::new()),
            |r: &mut Seen| r.id = Field::Bad,
            |r: &mut Seen| r.group = Field::Bad,
            |r: &mut Seen| r.application = Field::Bad,
            |r: &mut Seen| r.direction = 0,
        ] {
            let mut r = rule("a", "n", STATUS_OK);
            assert!(r.readable());
            damage(&mut r);
            assert!(!r.readable());
        }
    }

    /// U-6: the cross-check with the registry.
    #[test]
    fn the_registry_must_bear_the_rules_out() {
        let rules = good(100);
        // Nothing to compare with.
        let (c, v) = judged(&rules, |_| None);
        assert_eq!((c.readable, c.comparable), (100, 0));
        assert!(matches!(v, Verdict::Unreadable(_)));
        // Values that cannot be compared are not disagreements, but twenty
        // comparable ones are needed.
        let some = |n: usize| {
            let rules = rules.clone();
            move |id: &str| {
                let at: usize = id[1..].parse().unwrap();
                Some(if at < n {
                    value(rules[at].name.text().unwrap())
                } else {
                    "v2.31|Dir=In|Future=1|".to_owned()
                })
            }
        };
        assert!(matches!(judged(&rules, some(19)).1, Verdict::Unreadable(_)));
        let (c, v) = judged(&rules, some(20));
        assert_eq!((c.comparable, c.agreeing), (20, 20));
        assert_eq!(v, Verdict::Accepted);
        // Fewer readable rules than twenty: all of them must be comparable.
        let few = good(5);
        assert_eq!(judged(&few, registry(&few)).1, Verdict::Accepted);
        // A shifted layout reads other strings as the name.
        let shifted = |wrong: usize| {
            let rules = rules.clone();
            move |id: &str| {
                let at: usize = id[1..].parse().unwrap();
                Some(value(if at < wrong {
                    "something else"
                } else {
                    rules[at].name.text().unwrap()
                }))
            }
        };
        assert_eq!(judged(&rules, shifted(10)).1, Verdict::Accepted);
        let (c, v) = judged(&rules, shifted(11));
        assert_eq!((c.comparable, c.agreeing), (100, 89));
        assert!(matches!(v, Verdict::Unreadable(_)));
    }

    #[test]
    fn agreement_covers_direction_name_group_and_application() {
        let mut r = rule("a", "N", STATUS_OK);
        r.group = Field::Text("G".into());
        r.application = Field::Text(r"C:\x.exe".into());
        r.direction = 2;
        let stored = parse(r"v2.30|Dir=Out|Name=n|EmbedCtxt=g|App=c:\X.exe|").unwrap();
        assert!(agrees(&r, &stored));
        for other in [
            r"v2.30|Dir=In|Name=n|EmbedCtxt=g|App=c:\X.exe|",
            r"v2.30|Dir=Out|Name=m|EmbedCtxt=g|App=c:\X.exe|",
            r"v2.30|Dir=Out|Name=n|App=c:\X.exe|",
            r"v2.30|Dir=Out|Name=n|EmbedCtxt=g|",
            r"v2.30|Name=n|EmbedCtxt=g|App=c:\X.exe|",
        ] {
            assert!(!agrees(&r, &parse(other).unwrap()), "{other}");
        }
    }

    /// U-8: package and user-owned rules carry no weight.
    #[test]
    fn scoped_rules_do_not_move_the_counts() {
        let rules = good(100);
        let before = judged(&rules, registry(&rules));
        let mut crowded = rules.clone();
        for i in 0..500 {
            let mut r = rule(&format!("p{i}"), "EasyTier x", 0x7777_0000);
            r.scoped = true;
            r.name = if i % 2 == 0 { Field::Bad } else { r.name };
            crowded.push(r);
        }
        let c = count(&crowded, registry(&rules));
        assert_eq!(c, before.0);
        assert_eq!(verdict(crowded.len(), 600, &c), Verdict::Accepted);
        // A registry value scoped to a package is not compared either.
        let one = [rule("a", "n", STATUS_OK)];
        let c = count(&one, |_| {
            Some("v2.31|Dir=In|Name=n|AppPkgId=S-1-15-2-1|".into())
        });
        assert_eq!((c.readable, c.comparable), (1, 0));
    }
}
