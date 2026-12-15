//! Per-label Unicode script-mixing check inspired by UTS #39 Restriction-Level Detection.
//!
//! Each DNS label is validated independently using Unicode `Script` and `Script_Extensions`
//! (UAX #24) so legitimate multi-label domains that combine ASCII labels with a non-Latin label
//! (such as `www.食狮.公司.cn` or `example.рф`) are accepted, while single-label cross-script
//! homographs (such as mixing Latin and Cyrillic, or attaching a `Common` character whose
//! `Script_Extensions` exclude the label's script) are rejected.
//!
//! Note: this check enforces per-label script set compatibility (single-script labels plus
//! standard Latin + CJK profiles) and does not implement the full UTS #39 Identifier Profile
//! (`Identifier_Status`) or confusable skeleton algorithm.

use unicode_script::{Script, ScriptExtension, UnicodeScript};

/// Returns `true` if `label` satisfies the per-label script-mixing policy:
///
/// - Uses Unicode `Script_Extensions` (resolved script set intersection) so `Common`/`Inherited`
///   characters with restrictive `Script_Extensions` (such as U+30FC `ー` or U+0640 `ـ`) are only
///   accepted alongside compatible scripts.
/// - Any single-script label (non-empty `Script_Extensions` intersection across all characters) is
///   allowed, including pure `Common`/`Inherited` labels (digits, hyphens).
/// - Standard CJK + Latin profiles are allowed:
///   - Japanese: `{Latin, Han, Hiragana, Katakana}`
///   - Chinese: `{Latin, Han, Bopomofo}`
///   - Korean: `{Latin, Han, Hangul}`
/// - Any other multi-script combination within a single label (for example Latin + Cyrillic,
///   Latin + Greek, or Cyrillic + Japanese Katakana prolonged sound mark) is rejected.
#[must_use]
pub(crate) fn is_label_script_safe(label: &str) -> bool {
    // Fast path: if all characters share at least one common script via Script_Extensions
    // (Single-Script under UTS #39 §5.1), the label is safe.
    if !ScriptExtension::for_str(label).is_empty() {
        return true;
    }

    // Otherwise check the three UTS #39 Highly Restrictive Latin + CJK script combinations.
    let latin = ScriptExtension::from(Script::Latin);
    let han = ScriptExtension::from(Script::Han);
    let japanese = latin
        .union(han)
        .union(Script::Hiragana.into())
        .union(Script::Katakana.into());
    let chinese = latin.union(han).union(Script::Bopomofo.into());
    let korean = latin.union(han).union(Script::Hangul.into());

    let fits = |allowed: ScriptExtension| -> bool {
        label
            .chars()
            .all(|ch| !ch.script_extension().intersection(allowed).is_empty())
    };

    fits(japanese) || fits(chinese) || fits(korean)
}

#[cfg(test)]
mod tests {
    use super::is_label_script_safe;

    #[test]
    fn allows_single_script_and_cjk_latin_profiles() {
        assert!(is_label_script_safe("example"));
        assert!(is_label_script_safe("123-456"));
        assert!(is_label_script_safe("faß"));
        assert!(is_label_script_safe("яндекс"));
        assert!(is_label_script_safe("食狮"));
        assert!(is_label_script_safe("الاعلى-للاتصالات"));
        assert!(is_label_script_safe("தமிழ்"));
        assert!(is_label_script_safe("test日本語"));
        assert!(is_label_script_safe("한글test"));
        // Katakana with U+30FC prolonged sound mark (Script=Common, Script_Extensions={Hira,Kana})
        assert!(is_label_script_safe("ラーメン"));
        assert!(is_label_script_safe("testー"));
    }

    #[test]
    fn rejects_homograph_and_script_extension_mismatches() {
        // Latin 'p' + Cyrillic 'а' (U+0430) + Latin 'ypal'
        assert!(!is_label_script_safe("p\u{0430}ypal"));
        // Latin 'g' + Greek 'ο' (U+03BF) + Latin 'ogle'
        assert!(!is_label_script_safe("g\u{03BF}ogle"));
        // Cyrillic + Greek
        assert!(!is_label_script_safe("\u{0430}\u{03BF}"));
        // Arabic + Latin
        assert!(!is_label_script_safe("a\u{0627}"));
        // Mixing Japanese Kana and Korean Hangul in one label
        assert!(!is_label_script_safe("あ한"));
        // Cyrillic + U+30FC (Script=Common, Script_Extensions={Hiragana, Katakana})
        assert!(!is_label_script_safe("а\u{30FC}"));
        // Latin + U+0640 Arabic Tatweel (Script=Common, Script_Extensions excludes Latin/CJK)
        assert!(!is_label_script_safe("a\u{0640}"));
    }
}
