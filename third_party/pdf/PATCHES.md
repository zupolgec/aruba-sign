# Local hardening of digitorus/pdf v0.1.2

Source copied from the pinned module, with its BSD license retained.
The import path/API stays unchanged for pdfsign. Local changes:

- lex.go: cap readObject recursion at 128 and objects per parsing buffer at 100,000.
  This also covers dictionaries/arrays read from compressed object streams.
- lex.go: cap consumed parsing bytes per buffer at 64 MB.
- read.go: cap xref tables/streams at 1,000,000 entries and field widths at 8;
- read.go: cap indirect reference resolution and object stream Extends chains at 64;
  cap objects declared in an object stream at 100,000.
- read.go: decode each object stream once per Reader and index its offsets;
  total decoded object stream data capped at 64 MB per document. Resolved objects
  are cached; cyclic object dependencies are rejected.
- lex.go/read.go: document-wide budgets shared by every buffer of a Reader,
  scaled with the file size: 128 MB + 2×size consumed bytes, 1,000,000 + 4×size
  objects, 4,000,000 + 4×size resolve calls. Only valid value types are cached.
- read.go: an object stream header may end exactly at First.
- read.go: PNG predictors 10-15 (all row filters, Colors/BitsPerComponent)
  replace the PNG-Up-only reader; predictor 1 accepted; others rejected;
  a predictor row is capped at 4 MB.
- read.go: no output on stdout for unknown predictors or xref stream types.
- read.go: added `Value.RawReader` (stream bytes as stored, no filters).
- read.go: added `Value.KeyIsRef` and `Value.IndexIsRef` (new API, used by the
  revision comparison to memoize only indirect objects).
- read.go: added `Value.KeyRef` and `Value.IndexRef` (new API): object number and
  generation of an indirect reference even when it cannot be resolved, so the
  PAdES writer copies references exactly instead of turning them into null.

The library uses panic for parsing errors; callers must recover at their public
PDF boundaries. These limits turn the reviewed stack-overflow case into a normal
unsupported/malformed input error. This patch is not a general memory sandbox.
Track these changes when updating upstream. Upstream version and module checksums
remain recorded in go.sum; the build uses the local replacement shown in go.mod.

Encryption (Standard handler, V 4 / R 4 AESV2), for verifying signed PDFs that
open with an empty user password:
- read.go: `/EncryptMetadata false` adds 0xFFFFFFFF to the key (Algorithm 2
  step f); without it these documents failed as "invalid password".
- read.go: AES-128-CBC string decryption (16-byte IV, PKCS#5 padding) instead
  of a panic; a string not in that form is returned unchanged.
- lex.go: a dictionary's /Contents string is read undecrypted and decrypted
  only when the dictionary has no /ByteRange: signature /Contents is never
  encrypted (PDF 32000-1 §7.6.1), and decrypting it broke the ByteRange check.
- read.go: `RawReader` also serves encrypted streams, as stored (ciphertext):
  equal bytes under the same object number are still equal content.
