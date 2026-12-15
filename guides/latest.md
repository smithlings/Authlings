# The latest chapter and its rotation

The last chapter, `exercises/17_latest`, holds exercises on auth standards
that are still moving: Internet-Drafts, documents approved but not yet
numbered, and RFCs published since the last rotation. The first set is
OAuth 2.1, RFC 8725bis, RFC 6265bis, Client ID Metadata Documents and
Transaction Tokens.

## The rule

1. Each exercise pins the revision it was written against, in its header
   and in the chapter README: `draft-ietf-oauth-v2-1-18`, not "OAuth 2.1".
   Section numbers and quotes come from that revision.
2. Each exercise has a row in the chapter README's table saying which
   chapter it moves to once the document is final. An exercise without a
   destination does not get merged.
3. Nothing else in the repo depends on `17_latest`. Another chapter may cite
   a draft, but it teaches the rule in its own header.
4. The chapter's mixed exercise is deleted at rotation. The exercises that
   moved already cover its ideas.
5. When a document is published, no chapter may still teach what it
   replaced. If RFC 8725bis changes a rule `07_jose` teaches, `07_jose`
   changes in the same rotation.

## Steps for a rotation

1. Re-read the status of every document the chapter cites, at
   [datatracker.ietf.org](https://datatracker.ietf.org) or the publisher,
   and update [spec-status.md](spec-status.md).
2. For a draft with a new revision: diff the cited sections against the
   pinned revision. Update the quote, the section number and the pin, or
   leave the pin if nothing the exercise relies on changed.
3. For a document that became an RFC or a final specification: move its
   exercises, in both `exercises/` and `solutions/`, to the chapter their
   table row names. Put them before that chapter's `real_<library>` and
   mixed exercises, renumber the chapter so there are no gaps, and replace
   the draft citation with the RFC number and section.
4. Delete the old mixed exercise from both trees.
5. Apply rule 5: grep the other chapters for anything the new document
   changes or forbids.
6. Pick the new drafts a working auth implementer will meet. Write one
   exercise each, pinned, then a mixed exercise that also uses an earlier
   chapter.
7. Rewrite the chapter README: the pinned revisions, the table with a
   destination for every exercise, and what was left out with the reason.
8. Run `npm run verify -- shipped 17` and `npm run verify -- solutions 17`,
   then the same for every chapter that received an exercise.
9. Add each new source to `CREDITS.md`.

## Current pins

Checked on datatracker.ietf.org on 2026-12-15. None of these has an RFC
number yet.

| Draft                                        | Revision | State                                | Moves to                    |
| -------------------------------------------- | -------- | ------------------------------------ | --------------------------- |
| draft-ietf-oauth-v2-1                        | -18      | WG Document                          | 08_oauth                    |
| draft-ietf-oauth-rfc8725bis                  | -10      | RFC Editor queue, obsoletes RFC 8725 | 07_jose                     |
| draft-ietf-httpbis-rfc6265bis                | -22      | RFC Editor queue, obsoletes RFC 6265 | 05_sessions_and_browsers    |
| draft-ietf-oauth-client-id-metadata-document | -03      | WG Document                          | 08_oauth                    |
| draft-ietf-oauth-transaction-tokens          | -11      | WG consensus, waiting for write-up   | 16_signatures_and_workloads |
