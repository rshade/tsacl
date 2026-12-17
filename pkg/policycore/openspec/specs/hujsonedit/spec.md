# Hujsonedit Specification

## Purpose

Provide schema-agnostic, comment-preserving RFC 6902 edits to HuJSON
documents — build `PatchOperation` values and apply them to a file or to an
in-memory document — carrying no knowledge of any particular document's
fields.

## Requirements

### Requirement: A patch either fully applies or leaves the document untouched

`PatchBytes` SHALL apply every operation in order and then author every
comment, returning the reformatted result, without ever mutating its input
byte slice. If any operation or comment fails, `PatchBytes` SHALL return no
document. `WritePatch` SHALL write the file atomically, and if `PatchBytes`
fails, the on-disk file SHALL remain byte-for-byte unchanged.

#### Scenario: A rejected comment leaves the file unmodified

- **WHEN** `WritePatch` is called with a `PatchComment` whose text contains a
  newline
- **THEN** it returns an error and the file on disk is unchanged from before
  the call

#### Scenario: PatchBytes does not mutate its input

- **WHEN** `PatchBytes` is called on a byte slice with `PatchAdd`
- **THEN** the caller's original slice is unchanged afterward, and the
  returned patched document is a separate value

### Requirement: WritePatch and PatchBytes produce byte-identical output

For the same starting document and the same operations, `WritePatch` SHALL
write to disk exactly the bytes `PatchBytes` returns, since `WritePatch` is
defined as `PatchBytes` bracketed by a read and an atomic write.

#### Scenario: Add, remove, and comment operations agree between the two entry points

- **WHEN** the same document and the same `PatchAdd`/`PatchRemove`/`PatchComment`
  operations are run once through `PatchBytes` and once through `WritePatch`
- **THEN** the bytes `WritePatch` wrote to disk equal the bytes `PatchBytes`
  returned

### Requirement: Comments append after existing ones, skip exact duplicates, or overwrite

`PatchComment` SHALL author its trimmed text as a leading `//`-prefixed line comment
on the target node, appended after any comments already there, unless that
exact trimmed text is already present, in which case it SHALL be skipped.
`PatchCommentOverwrite` SHALL instead replace every comment already
attached to that node with the new text. Comment text SHALL be validated by
`ValidateCommentText`, which SHALL reject empty or whitespace-only text, text
containing a carriage return or newline, and invalid UTF-8.

#### Scenario: An identical comment is not duplicated

- **WHEN** a node already carries the comment `"already here"` and
  `PatchComment("already here", …)` is applied to it
- **THEN** `LeadingComments` still reports exactly one comment on that node

#### Scenario: PatchCommentOverwrite replaces every existing comment

- **WHEN** a node carries two comment lines and `PatchCommentOverwrite("new
  note", …)` is applied
- **THEN** `LeadingComments` reports exactly one comment, `"new note"`

### Requirement: LeadingComments reports no comments for an absent node, never an error

`LeadingComments` SHALL return `nil` and no error when the node at the given
segments does not exist in the document, since nothing is there yet to carry
a comment; it SHALL return an error only when a segment indexes into
something that cannot be indexed (a literal, or an out-of-range array
position via an operation).

#### Scenario: An absent node reports no comments and no error

- **WHEN** `LeadingComments` is called on a segment path that does not exist
  in the document
- **THEN** it returns `(nil, nil)`

### Requirement: ResolveKey bridges an aliased top-level key before every access

When a non-nil `ResolveKey` is supplied, `WritePatch`, `PatchBytes`, and
`LeadingComments` SHALL apply it to the first path segment of every
operation and comment before resolving that segment against the document,
letting a caller's schema alias a legacy-cased top-level key without
changing how operations are authored.

#### Scenario: An operation resolves through an aliased top-level key

- **WHEN** a document spells its top-level key `"Foo"` and a `resolve`
  function maps the canonical `"foo"` to `"Foo"` when present, and
  `WritePatch` is called with `PatchAdd(value, "foo", "nested")`
- **THEN** `resolve` is invoked and the value is written under `/Foo/nested`

### Requirement: File reads are bounded

Every file read by `ParseFile`, `WritePatch`, `LeadingComments`, and the
bounded raw read SHALL accept a file of exactly the limit and SHALL reject
a larger file with code `config_too_large`, exit code 2, and the text
`<path>: config exceeds maximum size of <limit> bytes`. The default limit
SHALL be the exported `DefaultMaxBytes`, 16 MiB (16777216).

#### Scenario: The boundary

- **WHEN** `ParseFile` reads a valid document of exactly `DefaultMaxBytes`
  bytes, and then one of `DefaultMaxBytes+1` bytes
- **THEN** the first parses and the second fails with `config_too_large`
  before any parse

#### Scenario: An oversize file is never rewritten

- **WHEN** `WritePatch` is called on a file one byte over the limit
- **THEN** it fails with `config_too_large` and the file on disk is
  unchanged

### Requirement: The read limit is configurable up to ax-go's ceiling

A caller SHALL be able to set the limit for a read, `WritePatch` included,
to any value from 1 through ax-go's `config.MaxBytesCeiling`. A zero limit
SHALL mean the default. A negative limit, or one above the ceiling, SHALL
fail with code `config_max_bytes_invalid` and exit code 2 before the file
is opened.

#### Scenario: A raised limit accepts a larger file

- **WHEN** a 2 MiB document is read with the limit set to 4 MiB
- **THEN** it is read without error

#### Scenario: An out-of-range limit

- **WHEN** a read is attempted with the limit set to
  `MaxBytesCeiling + 1`
- **THEN** it fails with `config_max_bytes_invalid` and the file is not
  opened

### Requirement: A bounded raw read returns the bytes unparsed

The package SHALL provide a bounded read that returns a file's bytes under
the same limit, so a caller that decodes the document itself applies the
same limit as `ParseFile`.

#### Scenario: Raw bytes are returned verbatim

- **WHEN** the bounded raw read is called on a file under the limit
- **THEN** it returns exactly the file's bytes

### Requirement: Bytes the caller already holds parse with the same classification

The package SHALL parse a document the caller already holds, under a name
used only in the error text. A document that is not valid HuJSON SHALL fail
with `config_invalid` and the text `<name>: <hujson error>`, the same text
`ParseFile` produces for a file at that path.

#### Scenario: Parsing held bytes

- **WHEN** the bytes `{"grants": [,}` are parsed under the name
  `policy.hujson`
- **THEN** the error code is `config_invalid` and the text is
  `policy.hujson: hujson: line 1, column 13: invalid character ',' at start of value`

### Requirement: Parse, patch, and comment failures carry stable error codes

A document that is not valid HuJSON SHALL fail with `config_invalid`. A
patch operation, prune, or segment path that cannot apply to the document
SHALL fail with `config_patch_invalid`. Comment text that
`ValidateCommentText` rejects SHALL fail with `comment_invalid`. Each
SHALL keep its existing text, hujson's line and column included.

#### Scenario: Malformed HuJSON keeps its position detail

- **WHEN** `ParseFile` reads `{"grants": [,}`
- **THEN** the error code is `config_invalid` and the text is
  `<path>: hujson: line 1, column 13: invalid character ',' at start of value`

#### Scenario: A remove of an absent member

- **WHEN** `PatchBytes` applies `PatchRemove("groups", "group:absent")` to a
  document with no such member
- **THEN** the error code is `config_patch_invalid`

### Requirement: Error codes and exit codes match ax-go config

For the same oversize input, out-of-range limit, and malformed input,
`hujsonedit` SHALL return the same `error_code` and exit code as ax-go's
`config.Parse`.

#### Scenario: Parity on oversize and malformed input

- **WHEN** the same oversize and malformed documents are passed to
  `config.Parse` and to `ParseFile`
- **THEN** each pair reports the same `error_code` and the same exit code
