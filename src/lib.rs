#![forbid(unsafe_code)]

/// Host-supplied permission for one in-memory edit. This is not OS isolation.
pub struct Approval {
    document: u64,
    revision: u64,
    text: String,
}

impl Approval {
    pub fn reviewed(document: u64, revision: u64, text: String) -> Self {
        Self { document, revision, text }
    }

    pub fn consume(self, document: u64, revision: u64, text: &str) -> bool {
        self.document == document && self.revision == revision && self.text == text
    }
}

#[test]
fn approval_is_bound_to_reviewed_text() {
    let grant = || Approval::reviewed(1, 2, "accepted".into());
    assert!(grant().consume(1, 2, "accepted"));
    assert!(!grant().consume(1, 3, "accepted"));
    assert!(!grant().consume(1, 2, "changed"));
    assert!(!grant().consume(2, 2, "accepted"));
}
