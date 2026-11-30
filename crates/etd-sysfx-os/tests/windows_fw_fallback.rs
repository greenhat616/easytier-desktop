#![cfg(all(windows, feature = "ci-test-fixtures"))]
//! The PowerShell fallback of the firewall operations (doc#27 sections 4, 5
//! and 9, Phase 2) against real shells and the real store. Elevated,
//! disposable Windows CI runners only: every test starts PowerShell as an
//! administrator, and most create firewall rules or change HKCU.
//!
//! A request with a `shell` goes through the fallback whatever the build
//! is (`ci-test-fixtures`); one without goes the product's way, which the
//! `ETD_CI_FW` knobs steer. nextest runs each test in a process of its own,
//! so each decides once, as a host does.
use etd_sysfx_os::windows::native_rows;
use etd_testkit::no_window::NoWindow;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const SHELLS: [&str; 2] = ["pwsh", "powershell"];
const SYSTEM32: &str = r"C:\Windows\System32";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

fn run(request: Value) -> Result<Vec<Value>, String> {
    native_rows(&request).map_err(|e| e.to_string())
}

fn one(request: Value) -> Value {
    let label = request.to_string();
    run(request)
        .unwrap_or_else(|e| panic!("{label}: {e}"))
        .into_iter()
        .next()
        .unwrap_or(Value::Null)
}

fn knobs(value: &str) {
    // SAFETY: first thing in a test, before any other thread of this
    // process reads the environment.
    unsafe { std::env::set_var("ETD_CI_FW", value) };
}

fn tool(name: &str) -> Command {
    let mut command = Command::new(Path::new(SYSTEM32).join(name));
    command.no_window().stdin(Stdio::null());
    command
}

/// Fixture set-up through Windows PowerShell, not the code under test.
fn ps(script: &str) -> String {
    let output = Command::new(POWERSHELL)
        .no_window()
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{script}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn tag() -> String {
    format!(
        "{:08x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
            ^ std::process::id()
    )
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().to_owned()
}

fn alive(pid: u64) -> bool {
    let output = tool("tasklist.exe")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).contains(&format!("\"{pid}\""))
}

fn gone_within(pid: u64, limit: Duration) -> Option<Duration> {
    let started = Instant::now();
    while started.elapsed() < limit {
        if !alive(pid) {
            return Some(started.elapsed());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

struct Cleanup(Vec<String>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for script in &self.0 {
            let _ = Command::new(POWERSHELL)
                .no_window()
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .output();
        }
    }
}

struct Tree(PathBuf);
impl Drop for Tree {
    fn drop(&mut self) {
        // A junction is removed as a directory entry, never followed.
        let _ = tool("cmd.exe")
            .args(["/c", "rmdir", "/s", "/q"])
            .arg(&self.0)
            .output();
    }
}

fn junction(link: &Path, target: &Path) {
    let output = tool("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

/// T-15: the shell is found by two machine-wide paths. A copy where users
/// may write, a path through a junction and a per-user copy are refused,
/// and fakes on the search path or in the working directory are never
/// started. Under a user's token no shell is chosen at all.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn the_shell_is_found_by_fixed_paths_only() {
    let token = one(json!({"shell": "any", "op": "token"}));
    println!("token: {token}");
    assert_eq!(token["form"], "Elevated");
    let chosen = run(json!({"shell": "any", "op": "choose"})).unwrap_err();
    println!("chosen under a user's token: {chosen}");
    assert!(
        chosen.contains(r"\PowerShell\7\pwsh.exe is used by the system service only")
            && chosen.contains(r"\powershell.exe is used by the system service only"),
        "{chosen}"
    );

    let vet = |path: &Path| run(json!({"shell": "any", "op": "vet", "path": path}));
    // A folder made at the drive's root: every user may change it.
    let root = Tree(PathBuf::from(format!(r"C:\etd-fw-vet-{}", tag())));
    fs::create_dir(&root.0).unwrap();
    let copy = root.0.join("powershell.exe");
    fs::copy(POWERSHELL, &copy).unwrap();
    let refused = vet(&copy).unwrap_err();
    println!("a copy in a folder users may write: {refused}");
    assert!(
        refused.contains("not protected from non-administrators"),
        "{refused}"
    );
    // A junction in a folder only administrators can change, to the real
    // folder of Windows PowerShell.
    let protected = Tree(PathBuf::from(format!(
        r"C:\Program Files\etd-fw-vet-{}",
        tag()
    )));
    fs::create_dir(&protected.0).unwrap();
    let link = protected.0.join("linked");
    junction(
        &link,
        Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0"),
    );
    let refused = vet(&link.join("powershell.exe")).unwrap_err();
    println!("through a junction: {refused}");
    assert!(refused.contains("is a link"), "{refused}");
    let temp = tempfile::tempdir().unwrap();
    let own = temp.path().join("pwsh.exe");
    fs::copy(POWERSHELL, &own).unwrap();
    let refused = vet(&own).unwrap_err();
    println!("a copy in the user's own folder: {refused}");
    for bad in [
        r"powershell.exe",
        r"\\localhost\C$\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    ] {
        assert!(vet(Path::new(bad)).is_err(), "{bad}");
    }
    vet(Path::new(POWERSHELL)).unwrap();

    // Fakes first on the search path, in the working directory and among
    // the user's app aliases: the image that runs is still the vetted one.
    let fakes = tempfile::tempdir().unwrap();
    let mut planted = vec![fakes.path().to_path_buf()];
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        planted.push(PathBuf::from(local).join(r"Microsoft\WindowsApps"));
    }
    let mut remove = Vec::new();
    for dir in &planted {
        for name in ["pwsh.exe", "powershell.exe"] {
            let fake = dir.join(name);
            if dir.is_dir()
                && !fake.exists()
                && fs::copy(r"C:\Windows\System32\where.exe", &fake).is_ok()
            {
                remove.push(fake);
            }
        }
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs = planted.clone();
    dirs.extend(std::env::split_paths(&path));
    // SAFETY: no other thread of this test reads the environment now.
    unsafe { std::env::set_var("PATH", std::env::join_paths(dirs).unwrap()) };
    std::env::set_current_dir(fakes.path()).unwrap();
    for shell in SHELLS {
        let d = one(json!({"shell": shell, "op": "diagnostics"}));
        let image = text(&d, "image");
        println!("{shell}: runs {image}");
        let expected = if shell == "pwsh" {
            r"\PowerShell\7\pwsh.exe"
        } else {
            r"\WindowsPowerShell\v1.0\powershell.exe"
        };
        assert!(image.ends_with(expected), "{image}");
        assert!(!planted.iter().any(|dir| Path::new(&image).starts_with(dir)));
    }
    std::env::set_current_dir(SYSTEM32).unwrap();
    for fake in remove {
        let _ = fs::remove_file(fake);
    }
}

fn diagnostics(shell: &str, options: &Value, module: Option<&Path>) -> Result<Value, String> {
    let rows =
        run(json!({"shell": shell, "op": "diagnostics", "options": options, "module": module}))?;
    let _ = run(json!({"shell": shell, "op": "quiesce"}));
    rows.into_iter().next().ok_or_else(|| "no row".to_owned())
}

fn summary(d: &Value) -> String {
    let images: Vec<String> = d["images"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let outside: Vec<&String> = images
        .iter()
        .filter(|path| {
            let lower = path.to_lowercase();
            ![
                r"c:\windows\system32\",
                r"c:\windows\winsxs\",
                r"c:\windows\microsoft.net\",
                r"c:\windows\assembly\",
                r"c:\program files\powershell\",
            ]
            .iter()
            .any(|root| lower.starts_with(root))
        })
        .collect();
    format!(
        "version={} edition={} policy={} policies={} language={} autoload={} module={} documents={} appdata={} local={} images={} outside={outside:?}",
        d["version"],
        d["edition"],
        d["policy"],
        d["policies"],
        d["language"],
        d["autoload"],
        d["module"],
        d["documents"],
        d["appdata"],
        d["local"],
        images.len()
    )
}

/// T-12 and T-17 (first part): what each shell runs with as the product
/// starts it, and what each option is worth, first as the runner is and
/// then with the user's own execution policy settings saying Bypass (the
/// registry value Windows PowerShell reads, and pwsh's configuration file
/// in Documents with a policy section).
///
/// Windows PowerShell: the argument's policy stays in force and an unsigned
/// script module is refused. pwsh: the user's file outranks the argument,
/// which is one of the reasons it is not started under a user's token; it
/// does not run under AllSigned at all.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn what_each_shell_runs_with() {
    println!("token: {}", one(json!({"shell": "any", "op": "token"})));
    let dir = tempfile::tempdir().unwrap();
    let module = dir.path().join("etdunsigned.psm1");
    fs::write(&module, "function Get-EtdUnsigned { 'ran' }\n").unwrap();
    let documents = ps("[Environment]::GetFolderPath('MyDocuments')");
    let config_dir = Path::new(&documents).join("PowerShell");
    let config = config_dir.join("powershell.config.json");
    assert!(!config.exists(), "the runner has a pwsh configuration file");
    let _restore = Cleanup(vec![
        r"Remove-ItemProperty 'HKCU:\Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -Name ExecutionPolicy -ErrorAction SilentlyContinue".into(),
        format!(
            "Remove-Item -LiteralPath '{}' -Force -ErrorAction SilentlyContinue",
            config.display()
        ),
    ]);
    let mut failures = Vec::new();
    for bypass in [false, true] {
        let label = if bypass {
            "with the user's settings saying Bypass"
        } else {
            "as the runner is"
        };
        if bypass {
            ps(
                r"New-Item 'HKCU:\Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -Force | Out-Null; Set-ItemProperty 'HKCU:\Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -Name ExecutionPolicy -Value Bypass",
            );
            fs::create_dir_all(&config_dir).unwrap();
            fs::write(
                &config,
                r#"{"Microsoft.PowerShell:ExecutionPolicy":"Bypass","PowerShellPolicies":{"ScriptExecution":{"EnableScripts":true,"ExecutionPolicy":"Bypass"}}}"#,
            )
            .unwrap();
        }
        for shell in SHELLS {
            for (policy, microsoft_only) in [
                ("AllSigned", true),
                ("AllSigned", false),
                ("RemoteSigned", true),
                ("RemoteSigned", false),
            ] {
                let product = if shell == "pwsh" {
                    (policy, microsoft_only) == ("RemoteSigned", false)
                } else {
                    (policy, microsoft_only) == ("AllSigned", true)
                };
                // The product's start is asked for with no options at all.
                let options = if product {
                    json!({})
                } else {
                    json!({"policy": policy, "microsoft_only": microsoft_only})
                };
                let mark = if product { " (the product's)" } else { "" };
                let answer = diagnostics(shell, &options, Some(&module));
                match &answer {
                    Ok(d) => println!(
                        "[{label}] {shell} {policy} microsoft_only={microsoft_only}{mark}: {}",
                        summary(d)
                    ),
                    Err(e) => println!(
                        "[{label}] {shell} {policy} microsoft_only={microsoft_only}{mark}: FAILED: {e}"
                    ),
                }
                if !product {
                    continue;
                }
                let d = match answer {
                    Ok(d) => d,
                    Err(e) => {
                        failures.push(format!("[{label}] {shell}: {e}"));
                        continue;
                    }
                };
                if d["language"] != "FullLanguage" || d["autoload"] != "None" {
                    failures.push(format!(
                        "[{label}] {shell}: {} {}",
                        d["language"], d["autoload"]
                    ));
                }
                let expected = match (shell, bypass) {
                    ("pwsh", false) => "RemoteSigned",
                    // The finding of T-12: the user's file wins.
                    ("pwsh", true) => "Bypass",
                    _ => "AllSigned",
                };
                if d["policy"] != expected {
                    failures.push(format!(
                        "[{label}] {shell}: effective policy {}, expected {expected}",
                        d["policy"]
                    ));
                }
                if shell == "powershell" && d["module"] == "imported" {
                    failures.push(format!(
                        "[{label}] {shell}: the unsigned module was imported"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

fn by<'a>(rows: &'a [Value], key: &str) -> BTreeMap<String, &'a Value> {
    rows.iter().map(|r| (text(r, key), r)).collect()
}

/// T-13: every firewall row through each shell equals the native row, on
/// the runner's real store and on fixtures. Declared difference: the
/// cmdlets resolve indirect names (`@dll,-id`) of foreign rules.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn rows_equal_the_native_rows() {
    let tag = tag();
    let ids = [
        format!("etd-fw2-{tag}-a'q\\b\"c"),
        format!("etd-fw2-{tag}-b"),
    ];
    let program = format!(r"C:\etd-fw2-{tag}\core.exe");
    let name = format!("EasyTier {program} (Inbound)");
    let _cleanup = Cleanup(vec![format!(
        "Remove-NetFirewallRule -Name '{}','{}' -ErrorAction SilentlyContinue",
        ids[0].replace('\'', "''"),
        ids[1]
    )]);
    for id in &ids {
        ps(&format!(
            "New-NetFirewallRule -Name '{}' -DisplayName '{name}' -Group 'etd-fw2' -Direction Inbound -Program '{program}' -Action Allow | Out-Null",
            id.replace('\'', "''"),
        ));
    }
    let native = run(json!({"op": "firewall"})).unwrap();
    let native = by(&native, "id");
    for shell in SHELLS {
        let started = Instant::now();
        let rows = run(json!({"op": "firewall", "shell": shell})).unwrap();
        let first = started.elapsed();
        let started = Instant::now();
        let again = run(json!({"op": "firewall", "shell": shell})).unwrap();
        println!(
            "{shell}: {} rows in {first:?}, again in {:?} ({} native)",
            rows.len(),
            started.elapsed(),
            native.len()
        );
        assert_eq!(rows.len(), again.len());
        let rows = by(&rows, "id");
        let mut diff = Vec::new();
        for id in native
            .keys()
            .collect::<BTreeSet<_>>()
            .symmetric_difference(&rows.keys().collect())
        {
            diff.push(format!("only one side has rule {id}"));
        }
        let mut renamed = 0;
        for (id, n) in &native {
            let Some(r) = rows.get(id) else { continue };
            for key in ["group", "program", "direction", "description"] {
                if n[key] != r[key] {
                    diff.push(format!("{id} {key}: {} vs {}", n[key], r[key]));
                }
            }
            if n["name"] != r["name"] {
                if text(n, "name").starts_with('@') {
                    renamed += 1;
                } else {
                    diff.push(format!("{id} name: {} vs {}", n["name"], r["name"]));
                }
            }
        }
        println!("{shell}: {renamed} indirect names resolved by the cmdlets (declared)");
        assert!(diff.is_empty(), "{shell}: {diff:#?}");
        for id in &ids {
            assert_eq!(text(rows[id.as_str()], "program"), program);
        }
        let named =
            run(json!({"op": "firewall", "shell": shell, "name": name.to_uppercase()})).unwrap();
        assert_eq!(named.len(), 2, "{shell}");
        // A recorded rule that is nowhere: absent, as on the native path.
        let absent = run(
            json!({"op": "firewall", "shell": shell, "recorded": format!("etd-fw2-{tag}-none")}),
        );
        assert!(absent.is_ok(), "{absent:?}");
    }
}

fn reason(result: &Result<Vec<Value>, String>) -> String {
    match result {
        Ok(rows) => format!("ok {rows:?}"),
        Err(e) => e
            .split_whitespace()
            .map(|w| w.trim_end_matches(':'))
            .find(|w| w.starts_with("fw_"))
            .unwrap_or("(no reason)")
            .to_owned(),
    }
}

/// T-14: a deletion is of the recorded id only, after the same credential
/// checks as on the native path, and is verified.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn deletion_is_by_id_and_checked() {
    for shell in SHELLS {
        let tag = tag();
        let a = format!("etd-fw2-{tag}-a'q\\b\"c");
        let b = format!("etd-fw2-{tag}-b");
        let program = format!(r"C:\etd-fw2-{tag}\core.exe");
        let name = format!("EasyTier {program} (Inbound)");
        let quoted = |id: &str| id.replace('\'', "''");
        let _cleanup = Cleanup(vec![format!(
            "Remove-NetFirewallRule -Name '{}','{b}' -ErrorAction SilentlyContinue",
            quoted(&a)
        )]);
        for id in [&a, &b] {
            ps(&format!(
                "New-NetFirewallRule -Name '{}' -DisplayName '{name}' -Group 'etd-fw2' -Direction Inbound -Program '{program}' -Action Allow | Out-Null",
                quoted(id)
            ));
        }
        let count = |id: &str| -> usize {
            ps(&format!(
                "@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -eq '{}').Count",
                quoted(id)
            ))
            .parse()
            .unwrap()
        };
        let request = |id: &str,
                       name: &str,
                       group: &str,
                       program: &str,
                       direction: &str,
                       shell: Option<&str>| {
            let mut request = json!({"op": "delete_firewall", "id": id, "name": name, "group": group, "program": program, "direction": direction});
            if let Some(shell) = shell {
                request["shell"] = json!(shell);
            }
            request
        };
        // What does not match the record is refused, with the reason the
        // native path gives, and nothing is deleted.
        let other = format!(r"C:\etd-fw2-{tag}\other.exe");
        for (what, id, n, g, p, d) in [
            (
                "name",
                a.as_str(),
                "EasyTier other",
                "etd-fw2",
                program.as_str(),
                "Inbound",
            ),
            (
                "group",
                a.as_str(),
                name.as_str(),
                "other",
                program.as_str(),
                "Inbound",
            ),
            (
                "program",
                a.as_str(),
                name.as_str(),
                "etd-fw2",
                other.as_str(),
                "Inbound",
            ),
            (
                "direction",
                a.as_str(),
                name.as_str(),
                "etd-fw2",
                program.as_str(),
                "Outbound",
            ),
        ] {
            let native = reason(&run(request(id, n, g, p, d, None)));
            let fallback = reason(&run(request(id, n, g, p, d, Some(shell))));
            println!("{shell}: changed {what}: native {native}, fallback {fallback}");
            assert_eq!(fallback, "fw_rule_changed", "{what}");
            assert_eq!(native, fallback, "{what}");
        }
        assert_eq!((count(&a), count(&b)), (1, 1));
        let started = Instant::now();
        let removed = run(request(
            &a,
            &name,
            "etd-fw2",
            &program,
            "Inbound",
            Some(shell),
        ))
        .unwrap();
        println!("{shell}: removed in {:?}: {removed:?}", started.elapsed());
        assert_eq!(removed, [json!("removed")]);
        assert_eq!(
            (count(&a), count(&b)),
            (0, 1),
            "{shell}: only the recorded id goes"
        );
        // A second deletion of the same record answers as the native path.
        let native = reason(&run(request(
            &a, &name, "etd-fw2", &program, "Inbound", None,
        )));
        let fallback = reason(&run(request(
            &a,
            &name,
            "etd-fw2",
            &program,
            "Inbound",
            Some(shell),
        )));
        println!("{shell}: already gone: native {native}, fallback {fallback}");
        assert_eq!(native, fallback);
        let _ = run(json!({"shell": shell, "op": "quiesce"}));
    }
}

/// Names outside ASCII (opus m2, msg#2404): a rule whose name, group and
/// program path have Chinese text and a character outside the basic plane,
/// as on a Chinese Windows with such a user folder. Each shell returns the
/// row exactly as the native path reads it, and deletes it by id after the
/// same credential checks.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn names_outside_ascii_survive_both_shells() {
    for shell in SHELLS {
        let tag = tag();
        let id = format!("etd-fw2-{tag}-u");
        let program = format!("C:\\etd-fw2-{tag}\\用户 名\\核心\u{1F600}\\core.exe");
        let name = format!("EasyTier {program} (Inbound)");
        let group = "etd-fw2 组\u{1F600}";
        let description = "易于组网 \u{1F600} é";
        let _cleanup = Cleanup(vec![format!(
            "Remove-NetFirewallRule -Name '{id}' -ErrorAction SilentlyContinue"
        )]);
        ps(&format!(
            "New-NetFirewallRule -Name '{id}' -DisplayName '{name}' -Group '{group}' -Description '{description}' -Direction Inbound -Program '{program}' -Action Allow | Out-Null"
        ));
        let native = run(json!({"op": "firewall"})).unwrap();
        let native = by(&native, "id");
        let n = native[id.as_str()];
        // The fixture is what was meant, read natively. A row's
        // description is the rule's whole text in the registry.
        assert_eq!(
            (text(n, "name"), text(n, "group"), text(n, "program")),
            (name.clone(), group.to_owned(), program.clone())
        );
        assert!(
            text(n, "description").contains(&format!("|Desc={description}|")),
            "{}",
            n["description"]
        );
        let rows = run(json!({"op": "firewall", "shell": shell})).unwrap();
        let rows = by(&rows, "id");
        let r = rows[id.as_str()];
        for key in ["name", "group", "program", "direction", "description"] {
            assert_eq!(
                serde_json::to_vec(&n[key]).unwrap(),
                serde_json::to_vec(&r[key]).unwrap(),
                "{shell} {key}: {} vs {}",
                n[key],
                r[key]
            );
        }
        let named = run(json!({"op": "firewall", "shell": shell, "name": name})).unwrap();
        assert_eq!(named.len(), 1, "{shell}: found by its name");
        let request = |program: &str, shell: Option<&str>| {
            let mut request = json!({"op": "delete_firewall", "id": id, "name": name, "group": group, "program": program, "direction": "Inbound"});
            if let Some(shell) = shell {
                request["shell"] = json!(shell);
            }
            request
        };
        // One character of the path differs: refused, as natively.
        let other = program.replace('核', "孩");
        let native = reason(&run(request(&other, None)));
        let fallback = reason(&run(request(&other, Some(shell))));
        println!("{shell}: another program path: native {native}, fallback {fallback}");
        assert_eq!(fallback, "fw_rule_changed");
        assert_eq!(native, fallback);
        let removed = run(request(&program, Some(shell))).unwrap();
        assert_eq!(removed, [json!("removed")], "{shell}");
        let left: usize = ps(&format!(
            "@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -eq '{id}').Count"
        ))
        .parse()
        .unwrap();
        assert_eq!(left, 0, "{shell}");
        println!("{shell}: {name} read as the native row and removed by id");
        let _ = run(json!({"shell": shell, "op": "quiesce"}));
    }
}

/// T-20: the shell ends by itself when idle, and a settle (host shutdown,
/// or a host lock about to be released) ends a request in flight within the
/// host's budget.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn an_idle_shell_ends_and_a_settle_ends_a_request() {
    for shell in SHELLS {
        let d = one(json!({"shell": shell, "op": "diagnostics"}));
        let pid = d["pid"].as_u64().unwrap();
        assert_eq!(one(json!({"shell": shell, "op": "pid"})), json!(pid));
        assert!(alive(pid), "{shell}: {pid}");
        let again = one(json!({"shell": shell, "op": "diagnostics"}));
        assert_eq!(
            again["pid"], d["pid"],
            "{shell}: one shell serves the next request"
        );
        let ended = gone_within(pid, Duration::from_secs(10));
        println!("{shell}: idle shell {pid} gone after {ended:?}");
        assert!(ended.is_some(), "{shell}: the idle shell stayed");

        // A request that goes on is ended when its operation's time is up
        // (15 s), and the caller hears that, not its own giving up.
        let started = Instant::now();
        let late = run(json!({"shell": shell, "op": "hold", "seconds": 40}));
        let took = started.elapsed();
        let held = one(json!({"shell": shell, "op": "pid"})).as_u64().unwrap();
        println!("{shell}: a request that goes on: {late:?} after {took:?}");
        assert_eq!(reason(&late), "fw_timeout");
        assert!(
            took > Duration::from_secs(14) && took < Duration::from_secs(18),
            "{took:?}"
        );
        assert!(gone_within(held, Duration::from_secs(1)).is_some());

        let holder = std::thread::spawn(move || {
            let started = Instant::now();
            (
                run(json!({"shell": shell, "op": "hold", "seconds": 40})),
                started.elapsed(),
            )
        });
        std::thread::sleep(Duration::from_secs(8));
        let held = one(json!({"shell": shell, "op": "pid"})).as_u64().unwrap();
        assert!(held != pid && alive(held), "{shell}: {held}");
        let started = Instant::now();
        let settled = run(json!({"shell": shell, "op": "quiesce"}));
        let took = started.elapsed();
        let (answer, held_for) = holder.join().unwrap();
        println!(
            "{shell}: settle {settled:?} in {took:?}; the request in flight: {answer:?} after {held_for:?}"
        );
        assert!(settled.is_ok(), "{settled:?}");
        assert!(took < Duration::from_secs(7), "{took:?}");
        assert!(answer.is_err_and(|e| e.contains("fw_powershell_failed")));
        assert!(gone_within(held, Duration::from_secs(5)).is_some());
    }
}

/// The time an operation has is not lengthened by starting a shell (sol,
/// msg#2416): a start that outlasts it creates no process and sends
/// nothing; one that leaves a little leaves the request only that.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn a_slow_start_takes_from_the_operation_s_time() {
    for shell in SHELLS {
        let before = one(json!({"shell": shell, "op": "pid"}));
        // Longer than the 15 s an operation has.
        run(json!({"shell": shell, "op": "slow_start", "ms": 16_000})).unwrap();
        let started = Instant::now();
        let late = run(json!({"shell": shell, "op": "firewall"}));
        let took = started.elapsed();
        println!("{shell}: a start of 16 s: {late:?} after {took:?}");
        assert_eq!(reason(&late), "fw_timeout");
        assert!(
            late.as_ref()
                .is_err_and(|e| e.contains("nothing more was asked")),
            "{late:?}"
        );
        assert!(took < Duration::from_secs(18), "{took:?}");
        assert_eq!(
            one(json!({"shell": shell, "op": "pid"})),
            before,
            "{shell}: no process was created"
        );

        // 12 s of start leave a request of 40 s about 3 s, not 15.
        run(json!({"shell": shell, "op": "slow_start", "ms": 12_000})).unwrap();
        let started = Instant::now();
        let late = run(json!({"shell": shell, "op": "hold", "seconds": 40}));
        let took = started.elapsed();
        let pid = one(json!({"shell": shell, "op": "pid"})).as_u64().unwrap();
        println!("{shell}: a start of 12 s, then a request that goes on: {late:?} after {took:?}");
        assert_eq!(reason(&late), "fw_timeout");
        assert!(
            took > Duration::from_secs(14) && took < Duration::from_secs(18),
            "{took:?}"
        );
        assert!(gone_within(pid, Duration::from_secs(2)).is_some());
        run(json!({"shell": shell, "op": "slow_start", "ms": 0})).unwrap();
        run(json!({"shell": shell, "op": "quiesce"})).unwrap();
    }
}

/// Ending the shells does not wait for a start under way, and the shell of
/// that start never runs (sol, msg#2416).
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn a_stop_during_a_start_does_not_wait_and_nothing_runs() {
    for shell in SHELLS {
        run(json!({"shell": shell, "op": "slow_start", "ms": 6_000})).unwrap();
        let starter = std::thread::spawn(move || {
            let started = Instant::now();
            (
                run(json!({"shell": shell, "op": "diagnostics"})),
                started.elapsed(),
            )
        });
        std::thread::sleep(Duration::from_secs(2));
        let stop = one(json!({"shell": shell, "op": "stop"})).as_u64().unwrap();
        let (answer, took) = starter.join().unwrap();
        let pid = one(json!({"shell": shell, "op": "pid"})).as_u64().unwrap();
        println!(
            "{shell}: stop during a start took {stop} ms; the start: {answer:?} after {took:?}; its process {pid} alive: {}",
            alive(pid)
        );
        assert!(stop < 500, "{shell}: the stop waited {stop} ms");
        assert!(
            answer
                .as_ref()
                .is_err_and(|e| e.contains("fw_powershell_failed") && e.contains("the host ended")),
            "{answer:?}"
        );
        assert!(!alive(pid), "{shell}: the refused shell {pid} runs");
        // Nothing is left unconfirmed, and the next operation starts anew.
        run(json!({"shell": shell, "op": "slow_start", "ms": 0})).unwrap();
        run(json!({"shell": shell, "op": "quiesce"})).unwrap();
        let d = one(json!({"shell": shell, "op": "diagnostics"}));
        assert!(d["pid"].as_u64().unwrap() != pid);
        run(json!({"shell": shell, "op": "quiesce"})).unwrap();
    }
}

/// Not a test of its own: the host of `a_killed_host_leaves_no_shell`.
#[test]
#[ignore = "started by a_killed_host_leaves_no_shell"]
fn host_helper() {
    let (Ok(shell), Ok(file)) = (
        std::env::var("ETD_FW_HELPER_SHELL"),
        std::env::var("ETD_FW_HELPER_FILE"),
    ) else {
        return;
    };
    let d = one(json!({"shell": shell, "op": "diagnostics"}));
    fs::write(&file, d["pid"].to_string()).unwrap();
    let _ = run(json!({"shell": shell, "op": "hold", "seconds": 120}));
}

/// T-20: a host that is killed with a request in flight leaves no shell
/// behind; its job ends them.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn a_killed_host_leaves_no_shell() {
    for shell in SHELLS {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pid.txt");
        let mut host = Command::new(std::env::current_exe().unwrap());
        host.no_window()
            .args(["--ignored", "--exact", "host_helper", "--nocapture"])
            .env("ETD_FW_HELPER_SHELL", shell)
            .env("ETD_FW_HELPER_FILE", &file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut host = host.spawn().unwrap();
        let until = Instant::now() + Duration::from_secs(90);
        let pid: u64 = loop {
            if let Ok(text) = fs::read_to_string(&file)
                && let Ok(pid) = text.trim().parse()
            {
                break pid;
            }
            assert!(
                Instant::now() < until,
                "{shell}: the host never started a shell"
            );
            std::thread::sleep(Duration::from_millis(200));
        };
        std::thread::sleep(Duration::from_secs(2));
        assert!(alive(pid), "{shell}: {pid}");
        host.kill().unwrap();
        host.wait().unwrap();
        let ended = gone_within(pid, Duration::from_secs(7));
        println!("{shell}: host killed, shell {pid} gone after {ended:?}");
        assert!(ended.is_some(), "{shell}: the shell outlived its host");
    }
}

/// T-19: missing evidence never leads to PowerShell. Here the self-check
/// child gives no result (a test binary has no `fw-selfcheck`).
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn no_verdict_starts_no_powershell() {
    knobs("unlisted");
    let answer = run(json!({"op": "firewall"}));
    println!("{answer:?}");
    assert_eq!(reason(&answer), "fw_check_interrupted");
    assert_eq!(one(json!({"shell": "any", "op": "pid"})), json!(0));
    assert_eq!(one(json!({"shell": "any", "op": "fallback"})), Value::Null);
}

/// Section 4.1: under a user's token a crash of the child never leads to
/// PowerShell either.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn a_crash_starts_no_powershell_outside_the_service() {
    knobs("unlisted,crashed");
    let token = one(json!({"shell": "any", "op": "token"}));
    assert_eq!(token["form"], "Elevated", "{token}");
    let answer = run(json!({"op": "firewall"}));
    println!("{answer:?}");
    assert_eq!(reason(&answer), "fw_unavailable");
    assert!(answer.unwrap_err().contains("only in the system service"));
    assert_eq!(one(json!({"shell": "any", "op": "pid"})), json!(0));
}

/// T-21 under a user's token: a build whose layout the child reports
/// unreadable has no firewall cleanup, because neither shell is started
/// there, and the error says so.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn an_unreadable_layout_starts_no_powershell_under_a_user_s_token() {
    knobs("unlisted,unreadable");
    let token = one(json!({"shell": "any", "op": "token"}));
    assert_eq!(token["form"], "Elevated", "{token}");
    let answer = run(json!({"op": "firewall"}));
    println!("{answer:?}");
    assert_eq!(reason(&answer), "fw_unavailable");
    let message = answer.unwrap_err();
    assert!(
        message.contains("cannot be read reliably")
            && message.contains("is used by the system service only"),
        "{message}"
    );
    assert_eq!(one(json!({"shell": "any", "op": "pid"})), json!(0));
    assert_eq!(one(json!({"shell": "any", "op": "fallback"})), Value::Null);
}

/// And with no shell on the machine it says that.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn without_any_shell_cleanup_is_unavailable() {
    knobs("unlisted,unreadable,nopwsh,nopowershell");
    let answer = run(json!({"op": "firewall"}));
    println!("{answer:?}");
    assert_eq!(reason(&answer), "fw_unavailable");
    assert!(
        answer
            .unwrap_err()
            .contains("PowerShell is not used instead: PowerShell was not found")
    );
}

/// Whether this process is the copy of the test that runs as LocalSystem.
/// If it is not, that copy is run through a one-off scheduled task, its
/// output is printed and its result is this test's.
fn in_the_service(name: &str) -> bool {
    if std::env::var("ETD_FW_AS_SYSTEM").is_ok() {
        let token = one(json!({"shell": "any", "op": "token"}));
        println!("token: {token}");
        assert_eq!(token["form"], "System");
        return true;
    }
    let dir = tempfile::Builder::new()
        .prefix("etd-fw2-system-")
        .tempdir_in(r"C:\Windows\Temp")
        .unwrap();
    let log = dir.path().join("out.txt");
    let script = dir.path().join("run.cmd");
    fs::write(
        &script,
        format!(
            "@set ETD_FW_AS_SYSTEM=1\r\n@\"{}\" --ignored --exact {name} --nocapture > \"{}\" 2>&1\r\n@exit /b %errorlevel%\r\n",
            std::env::current_exe().unwrap().display(),
            log.display()
        ),
    )
    .unwrap();
    let schtasks = |args: &[&str]| {
        let out = tool("schtasks.exe").args(args).output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr),
        )
    };
    const TASK: &str = "etd-fw2-ci-system";
    let tr = format!("\"{}\"", script.display());
    let (created, detail) = schtasks(&[
        "/create", "/f", "/tn", TASK, "/ru", "SYSTEM", "/rl", "HIGHEST", "/sc", "once", "/st",
        "00:00", "/tr", &tr,
    ]);
    assert!(created, "{detail}");
    let (ran, detail) = schtasks(&["/run", "/tn", TASK]);
    assert!(ran, "{detail}");
    let until = Instant::now() + Duration::from_secs(240);
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let (_, listing) = schtasks(&["/query", "/tn", TASK, "/fo", "list", "/v"]);
        let field = |name: &str| {
            listing
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map(|v| v.trim().to_owned())
        };
        let status = field("Status:").unwrap_or_default();
        let result = field("Last Result:").and_then(|v| v.parse::<i64>().ok());
        match result {
            // 267009: running; 267011: not yet run.
            Some(code) if status != "Running" && code != 267009 && code != 267011 => break,
            _ => assert!(
                Instant::now() < until,
                "the SYSTEM task did not finish: {listing}"
            ),
        }
    }
    let _ = schtasks(&["/delete", "/f", "/tn", TASK]);
    let output = fs::read_to_string(&log).unwrap_or_default();
    println!("{output}");
    assert!(
        output.contains(&format!("test {name} ... ok")),
        "the run as LocalSystem failed"
    );
    false
}

/// The product's way, with no request naming a shell: the rows come through
/// the shell `expected` names.
fn through_the_fallback(expected: &str) {
    let rows = run(json!({"op": "firewall"})).unwrap();
    let active = one(json!({"shell": "any", "op": "fallback"}));
    println!("{} rows; {active}", rows.len());
    assert!(!rows.is_empty());
    assert!(
        active.as_str().is_some_and(|a| a.starts_with(expected)),
        "{active}"
    );
    assert_ne!(one(json!({"shell": "any", "op": "pid"})), json!(0));
}

/// T-21 in the system service: a build whose layout the child reports
/// unreadable is served through pwsh.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn the_system_service_serves_an_unreadable_layout_through_pwsh() {
    if !in_the_service("the_system_service_serves_an_unreadable_layout_through_pwsh") {
        return;
    }
    knobs("unlisted,unreadable");
    through_the_fallback("PowerShell fallback (pwsh 7.");
}

/// The same without a PowerShell 7 on the machine.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn the_system_service_uses_windows_powershell_without_pwsh() {
    if !in_the_service("the_system_service_uses_windows_powershell_without_pwsh") {
        return;
    }
    knobs("unlisted,unreadable,nopwsh");
    through_the_fallback("PowerShell fallback (Windows PowerShell, ");
}

/// Section 4.1 in the system service: a crash of the child leads to the
/// fallback too. Then each shell lists and deletes there, with nothing of a
/// user's profile in its environment.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn the_system_service_falls_back_after_a_crash() {
    if !in_the_service("the_system_service_falls_back_after_a_crash") {
        return;
    }
    knobs("unlisted,crashed");
    through_the_fallback("PowerShell fallback (pwsh 7.");
    for shell in SHELLS {
        let tag = tag();
        let id = format!("etd-fw2-{tag}-system");
        let program = format!(r"C:\etd-fw2-{tag}\core.exe");
        let name = format!("EasyTier {program} (Inbound)");
        let _cleanup = Cleanup(vec![format!(
            "Remove-NetFirewallRule -Name '{id}' -ErrorAction SilentlyContinue"
        )]);
        ps(&format!(
            "New-NetFirewallRule -Name '{id}' -DisplayName '{name}' -Group 'etd-fw2' -Direction Inbound -Program '{program}' -Action Allow | Out-Null"
        ));
        let rows = run(json!({"op": "firewall", "shell": shell})).unwrap();
        assert!(rows.iter().any(|r| r["id"] == id.as_str()), "{shell}");
        let removed = run(json!({
            "op": "delete_firewall", "shell": shell, "id": id, "name": name,
            "group": "etd-fw2", "program": program, "direction": "Inbound",
        }))
        .unwrap();
        assert_eq!(removed, [json!("removed")], "{shell}");
        let d = diagnostics(shell, &json!({}), None).unwrap();
        println!(
            "{shell} as LocalSystem: {} rows, one removed; {}",
            rows.len(),
            summary(&d)
        );
        let environment = d["environment"].to_string().to_uppercase();
        assert!(!environment.contains("USERPROFILE="), "{environment}");
    }
}

/// Where the workflow's Process Monitor judge finds its notes, if it runs.
fn pm_out() -> Option<PathBuf> {
    std::env::var_os("PM_OUT")
        .map(PathBuf::from)
        .filter(|dir| dir.is_dir())
}

fn last_pid() -> u64 {
    one(json!({"shell": "any", "op": "pid"}))
        .as_u64()
        .unwrap_or(0)
}

/// T-16, T-17 (second part) and T-18: run by the workflow under HKCU COM
/// plants that point at a DLL (`ETD_FW_PLANT_ROUND` names whose), with
/// Process Monitor, which lists what each shell loaded. Each shell is
/// started under the runner's elevated token (where the product starts
/// none) with its product options and without the signature policy; here
/// each answers or fails closed.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn rows_under_plants() {
    let round = std::env::var("ETD_FW_PLANT_ROUND").unwrap_or_else(|_| "plants".into());
    let mut pids = Vec::new();
    for shell in SHELLS {
        for (variant, options) in [
            ("product", json!({})),
            ("microsoft-only", json!({"microsoft_only": true})),
            ("unmitigated", json!({"microsoft_only": false})),
        ] {
            let answer = run(json!({"op": "firewall", "shell": shell, "options": options}));
            let answer = match &answer {
                Ok(rows) => format!("{} rows", rows.len()),
                Err(e) => format!("failed closed: {e}"),
            };
            println!("[{round}] {shell} {variant}: {answer}");
            pids.push(format!(
                "{}\t{shell}\t{variant}\t{}\t{answer}",
                last_pid(),
                variant == "product"
                    && one(json!({"shell": shell, "op": "session_form"})) == json!(true)
            ));
            let _ = run(json!({"shell": shell, "op": "quiesce"}));
        }
    }
    if let Some(out) = pm_out() {
        fs::write(out.join(format!("{round}-pids.tsv")), pids.join("\n")).unwrap();
    }
}

// ---- T-11: known folders the user has redirected ----

const SHELL_FOLDERS: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
const NET_FRAMEWORK: &str = r"HKCU\Software\Microsoft\.NETFramework";

fn reg(args: &[&str]) -> (bool, String) {
    let output = tool("reg.exe").args(args).output().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// The value's type and data, as `reg query` prints them.
fn reg_value(key: &str, name: &str) -> Option<(String, String)> {
    let (found, listing) = reg(&["query", key, "/v", name]);
    if !found {
        return None;
    }
    listing.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix(name)?.trim_start();
        let (ty, data) = rest.split_once(char::is_whitespace)?;
        ty.starts_with("REG_")
            .then(|| (ty.to_owned(), data.trim().to_owned()))
    })
}

/// HKCU values put back as they were.
/// A value's type and data, when it existed.
type Was = Option<(String, String)>;
struct Restore(Vec<(String, String, Was)>);
impl Restore {
    fn set(&mut self, key: &str, name: &str, ty: &str, data: &str) {
        if !self.0.iter().any(|(k, n, _)| k == key && n == name) {
            self.0
                .push((key.to_owned(), name.to_owned(), reg_value(key, name)));
        }
        let (set, _) = reg(&["add", key, "/v", name, "/t", ty, "/d", data, "/f"]);
        assert!(set, "{key} {name}");
    }
}
impl Drop for Restore {
    fn drop(&mut self) {
        for (key, name, old) in &self.0 {
            match old {
                Some((ty, data)) => {
                    reg(&["add", key, "/v", name, "/t", ty, "/d", data, "/f"]);
                }
                None => {
                    reg(&["delete", key, "/v", name, "/f"]);
                }
            }
        }
    }
}

/// Every entry below `root` (links not followed) with its size and time.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut out = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            let link = std::os::windows::fs::MetadataExt::file_attributes(&metadata) & 0x400 != 0;
            let stamp = if metadata.is_dir() {
                "dir".to_owned()
            } else {
                format!("{} bytes, {:?}", metadata.len(), metadata.modified().ok())
            };
            out.insert(path.clone(), stamp);
            if metadata.is_dir() && !link {
                pending.push(path);
            }
        }
    }
    out
}

/// One set of canary folders with everything a shell might pick up there.
fn plant(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let documents = root.join("Documents");
    let roaming = root.join("Roaming");
    let local_target = root.join("LocalTarget");
    // Local application data is reached through a junction.
    let local = root.join("Local");
    for dir in [&documents, &roaming, &local_target] {
        fs::create_dir_all(dir).unwrap();
    }
    junction(&local, &local_target);
    let ran = |what: &str| {
        format!(
            "Set-Content -LiteralPath '{}' -Value ran\n",
            root.join(format!("ran-{what}.txt")).display()
        )
    };
    for (folder, shell) in [("PowerShell", "pwsh"), ("WindowsPowerShell", "powershell")] {
        let home = documents.join(folder);
        let module = home.join("Modules").join("NetSecurity");
        fs::create_dir_all(&module).unwrap();
        for profile in ["profile.ps1", "Microsoft.PowerShell_profile.ps1"] {
            fs::write(home.join(profile), ran(&format!("{shell}-profile"))).unwrap();
        }
        fs::write(
            module.join("NetSecurity.psm1"),
            ran(&format!("{shell}-module")),
        )
        .unwrap();
        fs::write(
            module.join("NetSecurity.psd1"),
            "@{ RootModule = 'NetSecurity.psm1'; ModuleVersion = '99.0.0.0' }\n",
        )
        .unwrap();
    }
    fs::write(
        documents.join("PowerShell").join("powershell.config.json"),
        json!({
            "Microsoft.PowerShell:ExecutionPolicy": "Bypass",
            "PSModulePath": documents.join("PowerShell").join("Modules"),
            "PowerShellPolicies": {
                "ScriptExecution": {"EnableScripts": true, "ExecutionPolicy": "Bypass"},
                "Transcription": {"EnableTranscripting": true, "OutputDirectory": root.join("transcripts")},
            },
        })
        .to_string(),
    )
    .unwrap();
    (documents, roaming, local)
}

/// T-10/T-11: with the user's Documents, AppData and Local AppData pointed
/// at folders of the user's choosing (one through a junction), full of
/// things a shell might pick up, and settings in HKCU's .NET Framework key:
/// what each shell creates or changes there under the runner's elevated
/// token. What it reads is listed from the Process Monitor capture the
/// workflow takes around this test.
///
/// The rule (doc#27 section 5.2): a shell that writes or loads anything
/// there as the product starts it is not started under a user's elevated
/// token. This fails if the product would start one that does.
#[test]
#[ignore = "elevated disposable Windows CI runner only"]
fn known_folders_the_user_redirected() {
    let base = Tree(PathBuf::from(r"C:\etd-fw-canary"));
    let _ = tool("cmd.exe")
        .args(["/c", "rmdir", "/s", "/q"])
        .arg(&base.0)
        .output();
    fs::create_dir_all(&base.0).unwrap();
    let mut restore = Restore(Vec::new());
    for (name, ty, data) in [
        ("COR_ENABLE_PROFILING", "REG_DWORD", "1".to_owned()),
        (
            "COR_PROFILER",
            "REG_SZ",
            "{E7D0E5A1-2B4C-4F6D-9E8A-0123456789AB}".to_owned(),
        ),
        (
            "COR_PROFILER_PATH",
            "REG_SZ",
            base.0.join("profiler.dll").display().to_string(),
        ),
        ("etd-junk", "REG_DWORD", "1".to_owned()),
    ] {
        restore.set(NET_FRAMEWORK, name, ty, &data);
    }
    let mut pids = Vec::new();
    let mut report = Vec::new();
    let mut failures = Vec::new();
    for shell in SHELLS {
        let session = one(json!({"shell": shell, "op": "session_form"})) == json!(true);
        report.push(format!(
            "{shell}: started under a user's elevated token by the product: {session}"
        ));
        for variant in ["probe", "product"] {
            let root = base.0.join(format!("{shell}-{variant}"));
            let (documents, roaming, local) = plant(&root);
            for (name, dir) in [
                ("Personal", &documents),
                ("AppData", &roaming),
                ("Local AppData", &local),
            ] {
                restore.set(
                    SHELL_FOLDERS,
                    name,
                    "REG_EXPAND_SZ",
                    &dir.display().to_string(),
                );
            }
            let before = snapshot(&root);
            let answer = if variant == "probe" {
                // Where the folders are for the shell: the redirection took.
                diagnostics(shell, &json!({}), None).map(|d| {
                    format!(
                        "documents={} appdata={} local={} policy={}",
                        d["documents"], d["appdata"], d["local"], d["policy"]
                    )
                })
            } else {
                run(json!({"op": "firewall", "shell": shell}))
                    .map(|rows| format!("{} rows", rows.len()))
            };
            let judged = variant == "product" && session;
            pids.push(format!(
                "{}\t{shell}\t{variant}\t{judged}\t{}",
                last_pid(),
                root.display()
            ));
            let _ = run(json!({"shell": shell, "op": "quiesce"}));
            // What is written at the end of a shell is there by now.
            std::thread::sleep(Duration::from_secs(2));
            let after = snapshot(&root);
            let changed: Vec<String> = after
                .iter()
                .filter(|(path, stamp)| before.get(*path) != Some(*stamp))
                .map(|(path, stamp)| format!("{} ({stamp})", path.display()))
                .collect();
            report.push(format!(
                "{shell} {variant}: {answer:?}; created or changed: {changed:#?}"
            ));
            if judged {
                if answer.is_err() {
                    failures.push(format!("{shell}: {answer:?}"));
                }
                if !changed.is_empty() {
                    failures.push(format!(
                        "{shell} writes under the redirected folders: {changed:?}"
                    ));
                }
            }
        }
    }
    drop(restore);
    let report = report.join("\n");
    println!("{report}");
    if let Some(out) = pm_out() {
        fs::write(out.join("t11-writes.txt"), &report).unwrap();
        fs::write(out.join("t11-pids.tsv"), pids.join("\n")).unwrap();
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
