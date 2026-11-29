use super::*;
use std::{collections::BTreeSet, fs, path::Path};

#[test]
fn system_language_selects_simplified_chinese_by_script_or_region() {
    for tag in ["zh-Hans", "zh-Hans-CN", "zh_CN", "ZH-sg"] {
        assert_eq!(language(Some(tag)), ZH_CN);
    }
    for tag in [
        None,
        Some(""),
        Some("zh-Hant-CN"),
        Some("zh-TW"),
        Some("zh"),
        Some("de-DE"),
    ] {
        assert_eq!(language(tag), EN);
    }
}

fn placeholders(message: &str) -> BTreeSet<&str> {
    message
        .split("%{")
        .skip(1)
        .map(|s| s.split_once('}').unwrap().0)
        .collect()
}

fn collect_calls(dir: &Path, used: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_calls(&path, used);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && path.file_name().unwrap() != "tests.rs"
        {
            let source = fs::read_to_string(path).unwrap();
            let source = source.split("#[cfg(test)]\nmod tests").next().unwrap();
            let source = source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            // Literal first arguments are required by the translation macro.
            for (index, _) in source.match_indices("t!(") {
                if source[..index].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    continue;
                }
                let tail = source[index + 3..].trim_start();
                if let Some(literal) = tail.strip_prefix('"') {
                    used.insert(literal.split_once('"').unwrap().0.to_owned());
                }
            }
        }
    }
}

#[test]
fn catalogs_cover_exactly_the_keys_used_and_preserve_parameters() {
    let mut used = BTreeSet::new();
    collect_calls(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut used,
    );
    for catalog in [&*ENGLISH, &*CHINESE] {
        let keys: BTreeSet<_> = catalog.keys().map(ToString::to_string).collect();
        let missing: Vec<_> = used.difference(&keys).collect();
        let unused: Vec<_> = keys.difference(&used).collect();
        assert!(missing.is_empty(), "missing translations: {missing:?}");
        assert!(unused.is_empty(), "unused translations: {unused:?}");
        for (key, text) in catalog {
            assert!(!text.trim().is_empty(), "{key}");
            assert_eq!(placeholders(text), placeholders(&ENGLISH[key]), "{key}");
        }
    }
}

#[test]
fn host_rejections_keep_the_originating_reason_and_feature_labels() {
    let failure = etd_app::Failure(etd_client::CallError::Rejected(etd_contract::ErrorDetail {
        code: etd_contract::ErrorCode::FeatureRejected as i32,
        message: "driver unavailable".into(),
        features: vec!["magic_dns".into(), "future_feature".into()],
        ..Default::default()
    }));
    let text = host::failure(&failure);
    assert!(text.contains("driver unavailable"));
    assert!(text.contains(label("editor.enable_magic_dns")));
    assert!(text.contains("future_feature"));
    let notice = etd_contract::v1::Notice {
        code: "future.notice".into(),
        message: "original detail".into(),
        ..Default::default()
    };
    let text = host::notice(&notice);
    assert!(text.contains(label("notice.unknown")));
    assert!(text.contains("[future.notice] original detail"));
}
