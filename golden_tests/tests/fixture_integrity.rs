use golden_tests::{
    verify_corpus_integrity, verify_faker_locales, verify_matcher_and_template_alignment,
    verify_protocol_contracts,
};

#[test]
fn golden_fixtures_meet_counts_uniqueness_expectations_and_zero_version_markers() {
    let counts = verify_corpus_integrity();
    let total: usize = counts.iter().map(|(_, n)| *n).sum();
    assert!(total >= 105, "expected >= 105 total fixtures, got {total}");
}

#[test]
fn protocol_contract_fixtures_roundtrip_validate_secrets_and_preserve_canonical_sha256() {
    let (positive_count, negative_count) = verify_protocol_contracts();
    assert!(positive_count >= 6);
    assert!(negative_count >= 4);
}

#[test]
fn faker_fixtures_match_embedded_locales_and_resolution_rules() {
    let locale_checks = verify_faker_locales();
    assert!(locale_checks >= 12);
}

#[test]
fn matcher_and_template_fixtures_align_with_core_enums_and_budgets() {
    verify_matcher_and_template_alignment();
}
