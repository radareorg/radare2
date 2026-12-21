# Function origin

Use `afio` to read the current function's origin and `afio app` to set it.
Use `aflo` for a compact list or `aflo app` to show application functions.
The tags are `unk` (unclassified), `app` (application), `lib` (dependency),
`sys` (system code) and `rt` (language runtime). Reset with `afio unk`.

Analysis plugins can set `RAnalFunction.origin` directly using the
`RAnalFcnOrigin` constants. The byte defaults to zero. This field is
independent of the library attribute, which also describes import stubs.
The JSON commands `afij` and `aflj` omit origin when it is unknown.

## Signatures

Generate a signature with `zaf` after classifying the function, or use
`za name O lib` to label an existing signature in the current space.
Use `za name O unk` to remove its label. The optional JSON field is
`"origin":"lib"`. Origin is metadata and does not contribute to match scores.

To classify an unlabelled signature collection, set `e zign.origin=lib`
before matching or scope the setting to one command with
`zfs libc.sig @e:zign.origin=lib`. The setting defaults to `unk`.
Existing function labels take precedence over a signature label, which
takes precedence over the fallback. Clear the function label before
rematching if you want to replace it. A match does not establish that
a function is pure, safe to inline, or unreachable.
