use qor_verify_wasm::blast_radius_counts as scan;

#[test]
fn canonical_cross_runtime_cases() {
    for (input, expected) in [
        (
            include_str!("diffs/multi.diff"),
            include_str!("diffs/multi.json"),
        ),
        (
            include_str!("diffs/rename.diff"),
            include_str!("diffs/rename.json"),
        ),
    ] {
        for text in [
            input.to_string(),
            input.trim_end().to_string(),
            input.replace('\n', "\r\n"),
        ] {
            assert_eq!(scan(&text), expected.trim_end());
        }
    }
}

#[test]
fn reject_partial_inputs() {
    for (input, code) in [
        ("--- a/x.rs", "NOT_A_DIFF"),
        ("diff --git a/x.rs b/x.rs", "NOT_A_DIFF"),
        (
            "--- a/x\n+++ b/x\n@@ -x +y @@\n-old\n+new",
            "MALFORMED_HUNK",
        ),
        (
            "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-old\n+new\n",
            "MALFORMED_HUNK",
        ),
        (
            "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n+extra",
            "MALFORMED_HUNK",
        ),
        (
            "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n--- a/y",
            "NOT_A_DIFF",
        ),
        ("diff --git a/x b/x\nGIT binary patch\n", "NOT_A_DIFF"),
        ("diff --git a/x b/y\nrename from x", "NOT_A_DIFF"),
    ] {
        assert_eq!(
            scan(input),
            format!(r#"{{"code":"{code}","ok":false}}"#),
            "{input}"
        );
    }
}

#[test]
fn headers_in_body_and_unrecognized_extensions() {
    let out = scan("--- a/x.zzz\n+++ b/x.zzz\n@@ -1 +1 @@\n--- old\n+++ new\n");
    for value in [
        r#""files_unparsed":1"#,
        r#""lines_added":1"#,
        r#""lines_removed":1"#,
    ] {
        assert!(out.contains(value), "{out}");
    }
    let moved = scan("diff --git a/contracts/a.rs b/docs/a.rs\nrename from contracts/a.rs\nrename to docs/a.rs\n");
    assert!(moved.contains(r#""frozen_surface_hit":1"#));
    assert!(moved.contains(r#""protected_paths_hit":1"#));
}
