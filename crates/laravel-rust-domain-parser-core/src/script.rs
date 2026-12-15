//! Per-label Unicode mixed-script detection following UTS #39 (Highly Restrictive profile).
//!
//! Each DNS label is validated independently so legitimate multi-label domains that combine ASCII
//! labels with a non-Latin label (such as `www.食狮.公司.cn` or `example.рф`) are accepted, while
//! single-label cross-script homographs (such as mixing Latin and Cyrillic characters in one label)
//! are rejected.

use unicode_script::{Script, UnicodeScript};

/// Returns `true` if `label` satisfies the UTS #39 Highly Restrictive single-label script profile:
///
/// - `Common` and `Inherited` characters (digits, hyphens, combining marks) are ignored.
/// - Zero or one remaining script is always allowed.
/// - Standard CJK + Latin profiles are allowed:
///   - Japanese: `{Latin, Han, Hiragana, Katakana}`
///   - Chinese: `{Latin, Han, Bopomofo}`
///   - Korean: `{Latin, Han, Hangul}`
/// - Any other multi-script combination within a single label (for example Latin + Cyrillic or
///   Latin + Greek) is rejected.
#[must_use]
pub(crate) fn is_label_script_safe(label: &str) -> bool {
    let mut first: Option<Script> = None;
    let mut has_latin = false;
    let mut has_han = false;
    let mut has_hiragana_or_katakana = false;
    let mut has_bopomofo = false;
    let mut has_hangul = false;
    let mut has_other_multi = false;

    for ch in label.chars() {
        let script = ch.script();
        if matches!(script, Script::Common | Script::Inherited | Script::Unknown) {
            continue;
        }
        match script {
            Script::Latin => has_latin = true,
            Script::Han => has_han = true,
            Script::Hiragana | Script::Katakana => has_hiragana_or_katakana = true,
            Script::Bopomofo => has_bopomofo = true,
            Script::Hangul => has_hangul = true,
            _ => {
                if let Some(prev) = first
                    && prev != script
                {
                    has_other_multi = true;
                }
            }
        }
        if first.is_none() {
            first = Some(script);
        } else if first != Some(script)
            && !matches!(
                script,
                Script::Latin
                    | Script::Han
                    | Script::Hiragana
                    | Script::Katakana
                    | Script::Bopomofo
                    | Script::Hangul
            )
        {
            has_other_multi = true;
        }
    }

    if has_other_multi {
        return false;
    }

    // If the first script was outside the CJK+Latin set, any Latin/CJK script makes it mixed.
    if let Some(prev) = first
        && !matches!(
            prev,
            Script::Latin
                | Script::Han
                | Script::Hiragana
                | Script::Katakana
                | Script::Bopomofo
                | Script::Hangul
        )
    {
        return !(has_latin || has_han || has_hiragana_or_katakana || has_bopomofo || has_hangul);
    }

    // Within {Latin, Han, Hiragana, Katakana, Bopomofo, Hangul}, allow:
    // - Japanese: Latin + Han + Hiragana + Katakana (no Bopomofo, no Hangul)
    // - Chinese:  Latin + Han + Bopomofo (no Hiragana/Katakana, no Hangul)
    // - Korean:   Latin + Han + Hangul (no Hiragana/Katakana, no Bopomofo)
    let jp = has_hiragana_or_katakana;
    let zh = has_bopomofo;
    let ko = has_hangul;
    let script_family_count = usize::from(jp) + usize::from(zh) + usize::from(ko);
    script_family_count <= 1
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
    }

    #[test]
    fn rejects_homograph_mixed_scripts() {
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
    }
}
