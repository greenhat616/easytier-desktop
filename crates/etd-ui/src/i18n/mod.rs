//! Desktop and gallery text share gpui-component's process-wide rust-i18n locale.
use std::{borrow::Cow, collections::HashMap, sync::LazyLock};

use gpui_kit::{Div, FontFallbacks, Styled, div};

pub(crate) mod acl;
pub(crate) mod cleanup;
pub(crate) mod host;
pub(crate) mod portal;
pub mod pseudo;

const EN: &str = "en";
const ZH_CN: &str = "zh-CN";

/// A localized explanation with optional original diagnostic text for disclosure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub summary: String,
    pub details: Option<String>,
}

impl Diagnostic {
    pub(crate) fn new(summary: impl Into<String>, details: impl Into<String>) -> Self {
        let details = details.into();
        Self {
            summary: summary.into(),
            details: (!details.trim().is_empty()).then_some(details),
        }
    }
}

/// Honor the saved desktop language before composing services or windows.
/// The gallery chooses its locale independently of product preferences.
pub fn init_desktop() {
    use etd_app::ui_prefs::{LanguagePreference, UiPreferencesStore};
    let language = UiPreferencesStore::default_store()
        .and_then(|store| store.load().ok())
        .map(|prefs| prefs.language)
        .unwrap_or_default();
    init(match language {
        LanguagePreference::ZhCn => Some(ZH_CN),
        LanguagePreference::En => Some(EN),
        LanguagePreference::FollowSystem => None,
    });
}

/// Select the desktop language. An explicit gallery choice takes precedence
/// over the OS locale. Traditional Chinese falls back to the English catalog.
pub fn init(preferred: Option<&str>) {
    let system = sys_locale::get_locale();
    gpui_kit::component::set_locale(language(preferred.or(system.as_deref())));
}

fn language(tag: Option<&str>) -> &'static str {
    let normalized = tag
        .unwrap_or_default()
        .split(['.', '@'])
        .next()
        .unwrap_or_default()
        .replace('_', "-")
        .to_ascii_lowercase();
    let mut subtags = normalized.split('-');
    if subtags.next() == Some("zh")
        && matches!(subtags.next(), None | Some("hans" | "cn" | "sg" | "my"))
    {
        ZH_CN
    } else {
        EN
    }
}

// Existing Fluent controls accept static labels, including the strings captured
// by accessibility callbacks. Keep borrowed embedded messages for their lifetime.
type Messages = HashMap<Cow<'static, str>, Cow<'static, str>>;

fn messages(locale: &str) -> Messages {
    crate::_rust_i18n_backend()
        .messages_for_locale(locale)
        .expect("the locale is embedded in etd-ui")
        .into_iter()
        .collect()
}

static ENGLISH: LazyLock<Messages> = LazyLock::new(|| messages(EN));
static CHINESE: LazyLock<Messages> = LazyLock::new(|| messages(ZH_CN));
static EXPANDED: LazyLock<Messages> = LazyLock::new(|| {
    ENGLISH
        .iter()
        .map(|(key, value)| (key.clone(), pseudo::expand(value).into()))
        .collect()
});

pub(crate) fn label(key: &'static str) -> &'static str {
    lookup(key).unwrap_or(key)
}

/// A dynamic registry key still resolves to a borrowed embedded message.
pub(crate) fn lookup(key: &str) -> Option<&'static str> {
    let messages = if pseudo::is_on() {
        &EXPANDED
    } else if &*rust_i18n::locale() == ZH_CN {
        &CHINESE
    } else {
        &ENGLISH
    };
    messages.get(key).map(|message| message.as_ref())
}

macro_rules! t {
    ($key:literal) => { $crate::i18n::label($key) };
    ($key:literal, $($name:ident = $value:expr),+ $(,)?) => {{
        let locale = rust_i18n::locale();
        let preview = $crate::i18n::pseudo::is_on();
        let locale = if preview { "en" } else { &*locale };
        let message = rust_i18n::t!($key, locale = locale, $($name = $value),+);
        if preview { $crate::i18n::pseudo::expand(&message) } else { message.into_owned() }
    }};
}
pub(crate) use t;

/// Keep the theme's primary font. Explicit Han fallback selects SC glyphs even
/// on a desktop whose own language would select a different regional variant.
pub(crate) fn root() -> Div {
    let mut root = div();
    if &*rust_i18n::locale() == ZH_CN {
        static FONTS: LazyLock<FontFallbacks> = LazyLock::new(|| {
            let families: &[&str] = if cfg!(windows) {
                &["Microsoft YaHei UI", "Microsoft YaHei"]
            } else if cfg!(target_os = "macos") {
                &["PingFang SC"]
            } else {
                &["Noto Sans CJK SC", "Noto Sans SC"]
            };
            FontFallbacks::from_fonts(families.iter().map(|font| (*font).to_owned()).collect())
        });
        root.text_style().font_fallbacks = Some(FONTS.clone());
    }
    root
}

#[cfg(test)]
mod tests;
