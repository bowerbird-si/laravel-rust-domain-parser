//! Official Mozilla Public Suffix List test vectors (`tests.txt`).
//!
//! Vectors are synced from <https://raw.githubusercontent.com/publicsuffix/list/main/tests/tests.txt>
//! (CC0-1.0) via `scripts/sync-lists.sh` and verified against the bundled PSL snapshot.

use laravel_rust_domain_parser_core::Rules;

const PSL_TESTS_TXT: &str = include_str!("data/psl_tests.txt");

#[test]
fn official_psl_test_vectors_pass() {
    let rules = Rules::bundled();
    let mut checked = 0usize;

    for (line_no, raw_line) in PSL_TESTS_TXT.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let mut parts = line.split_whitespace();
        let input_raw = parts
            .next()
            .unwrap_or_else(|| panic!("line {}: missing input", line_no + 1));
        let expected_raw = parts
            .next()
            .unwrap_or_else(|| panic!("line {}: missing expected output", line_no + 1));
        assert!(
            parts.next().is_none(),
            "line {}: unexpected extra tokens in `{line}`",
            line_no + 1
        );

        let input = if input_raw == "null" {
            None
        } else {
            Some(input_raw)
        };
        let expected = if expected_raw == "null" {
            None
        } else {
            Some(expected_raw)
        };

        let resolved = rules.resolve(input);
        let actual = resolved.registrable_domain().value();
        assert_eq!(
            actual,
            expected,
            "PSL test vector failed at line {} (`{line}`): input={input:?}, expected={expected:?}, got={actual:?} (suffix={:?})",
            line_no + 1,
            resolved.suffix().value()
        );
        checked += 1;
    }

    assert!(
        checked >= 75,
        "expected at least 75 PSL test vectors, checked {checked}"
    );
}
