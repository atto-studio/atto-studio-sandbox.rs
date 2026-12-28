//! External contract tests for the review approval grant.
//!
//! `Approval` is the sandbox crate's whole contract: host-supplied permission
//! for one in-memory edit, bound to a document, revision and exact text.
//! Note that `consume` takes the grant by value — one approval permits one
//! edit — so every assertion below builds a fresh grant.

use atto_studio_sandbox::Approval;

fn grant() -> Approval {
    Approval::reviewed(1, 0, "text".to_owned())
}

#[test]
fn exact_review_is_consumed() {
    assert!(grant().consume(1, 0, "text"));
}

#[test]
fn approval_is_bound_to_all_three_coordinates() {
    let g = Approval::reviewed(7, 3, "accepted".to_owned());
    assert!(g.consume(7, 3, "accepted"));
    let g = Approval::reviewed(7, 3, "accepted".to_owned());
    assert!(!g.consume(8, 3, "accepted"), "wrong document");
    let g = Approval::reviewed(7, 3, "accepted".to_owned());
    assert!(!g.consume(7, 4, "accepted"), "wrong revision");
    let g = Approval::reviewed(7, 3, "accepted".to_owned());
    assert!(!g.consume(7, 3, "changed"), "wrong text");
}

#[test]
fn empty_text_can_be_approved() {
    let g = Approval::reviewed(1, 0, String::new());
    assert!(g.consume(1, 0, ""));
    let g = Approval::reviewed(1, 0, String::new());
    assert!(!g.consume(1, 0, "x"));
}

#[test]
fn approval_does_not_take_ownership_of_the_subject_text() {
    // consume takes the approval by value and compares against a borrowed
    // &str; the original String remains usable afterwards.
    let text = "payload".to_owned();
    let g = Approval::reviewed(1, 0, text.clone());
    assert!(g.consume(1, 0, &text));
    assert_eq!(text, "payload");
}

#[test]
fn unicode_reviews_round_trip() {
    let g = Approval::reviewed(1, 0, "héllo wörld".to_owned());
    assert!(g.consume(1, 0, "héllo wörld"));
    let g = Approval::reviewed(1, 0, "héllo wörld".to_owned());
    assert!(!g.consume(1, 0, "hello world"));
}

#[test]
fn zero_coordinates_are_valid() {
    // Document and revision ids are not required to be non-zero.
    let g = Approval::reviewed(0, 0, "x".to_owned());
    assert!(g.consume(0, 0, "x"));
    let g = Approval::reviewed(0, 0, "x".to_owned());
    assert!(!g.consume(1, 0, "x"));
}

#[test]
fn a_near_miss_on_any_axis_is_refused() {
    // Exhaustive near-miss sweep around a reference grant.
    let ref_doc: u64 = 5;
    let ref_rev: u64 = 5;
    let ref_text = "reviewed";
    for (doc, rev, text) in [
        (ref_doc - 1, ref_rev, ref_text),
        (ref_doc + 1, ref_rev, ref_text),
        (ref_doc, ref_rev - 1, ref_text),
        (ref_doc, ref_rev + 1, ref_text),
        (ref_doc, ref_rev, "Reviewed"),
        (ref_doc, ref_rev, "reviewed "),
        (ref_doc, ref_rev, " reviewed"),
        (ref_doc, ref_rev, ""),
    ] {
        let g = Approval::reviewed(ref_doc, ref_rev, ref_text.to_owned());
        assert!(
            !g.consume(doc, rev, text),
            "near miss ({doc}, {rev}, {text:?}) must be refused"
        );
    }
}
