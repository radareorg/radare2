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

## Declaring module and object

Use `afim` and `afic` to read the current function's module and declaring
class or object. Set them in that order with `afim Demo.dll` and
`afic Example.View`. Changing or clearing the module clears the object.
Use `afic-` to clear the object or `afim-` to clear both. Neither changes
the origin. The optional JSON fields are `module` and `object`.

Plugins use `r_anal_function_set_owner` to intern both strings for the
analysis session. Leave missing fields NULL. If several declarations share
one function, report only the common ownership. A module name alone does
not prove application or library origin. These fields describe declarations,
not a particular receiver instance. New projects store ownership in an optional section that older
readers can skip. Project scripts encode names with the base64: prefix,
including names that contain spaces or command separators.

## Closest signature matches

For equal similarity scores, `zb` and `zbr` compare the declaring module,
then the object within a matching module (or two absent modules), then
origin. At each step agreement ranks first, missing evidence second and
conflict last. This ordering applies before the result limit. Thresholds
and reported similarity scores stay unchanged. `zbj` and `zbrj` expose
candidate context. Searching never assigns ownership.

## Ownership in signatures

`zaf` keeps the declaring module and object in the signature. `zj` exposes
the optional strings as `module` and `object`. In `z*` scripts, `za name M`
and `za name T` take base64-encoded values so punctuation and spaces survive
a round trip. A generated signature omits bundle-local `metro:` module IDs.

## Native binaries

Run `aaO` after function analysis to import declaring scopes from exact
function symbols. Existing owners take precedence. For aliases, keep the
module only if all recognized declarations agree, and drop conflicting
types. The pass reads Go package paths and pointer receivers, simple Swift
module and nominal identifiers, Rust crate roots and C++ class metadata.
It skips imports. A Rust path component alone cannot establish a class.
The pass leaves origin unchanged and does not create functions.
