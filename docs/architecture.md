# atto-studio-sandbox.rs architecture

Status: design notes for the current prototype. The README remains the
authority on scope.

## Role in the workspace

The sandbox crate is a dependency-free foundation alongside protocol, models
and agent. Its single type is `Approval`: the host's permission record for
one in-memory edit. The doc comment is explicit — *"This is not OS
isolation."*

## The type

```rust
pub struct Approval {
    document: u64,
    revision: u64,
    text: String,
}
```

- `Approval::reviewed(document, revision, text)` mints a grant for exactly
  those three coordinates.
- `consume(self, document, revision, text) -> bool` checks a candidate edit
  against the grant and **takes the grant by value**: one approval permits
  one edit. There is no counter, no reset and no shared state — reuse is
  impossible by construction, which is why `tests/contract.rs` builds a
  fresh grant for every assertion.

## Why value semantics

The alternative designs all carry hidden state:

- A consumable-with-refcell grant leaks "was this already spent?" into every
  caller.
- A grant that stores a flag makes double-apply possible.
- A grant keyed by (document, revision) alone would let a changed payload
  ride an approved coordinate.

Binding all three coordinates into one value, and moving that value on use,
makes the invalid states unrepresentable. The cost is that tests must mint
grants per assertion — an acceptable price for a contract this small.

## Consumers

- `atto-studio.rs` — `Buffer::apply` consumes the approval before committing
  a patch; a mismatched grant becomes `Rejection::Denied`.
- `atto-studio-integration.rs` — exercises approval + conflict interaction.

## Design rules

- **No dependencies**, not even protocol: the approval contract is more
  primitive than the patch contract.
- **String comparison is exact.** No trimming, no case folding, no unicode
  normalization — the reviewed text and the applied text must be
  byte-identical.
- **Zero coordinates are valid.** Ids and revisions are not required to be
  non-zero; `0` is an ordinary value.