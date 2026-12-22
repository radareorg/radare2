# Swift metadata on ARM64 Mach-O

Use `icj` to enumerate nominal types, fields, protocol descriptors and class
methods. `iccs` renders the Swift declarations. A field marked `enum indirect`
carries an indirect payload. Its position in the field list alone does not
establish a runtime tag.

## Querying the loader

```r2
icj
isq~swift.async
ik info/*~swift.
ik info/*~swift.conformance
```

The keys below live under `ik info/`. Replace `<va>` with a lowercase hexadecimal
virtual address including `0x`, without leading zeroes. These are the addresses
encoded in the image before applying a user-selected load bias. Look up a
single value with a command such as `ik info/swift.entry.vaddr`. Keep symbol
and class loading enabled to collect all the records.

| Key prefix | Address identifies | Values |
| --- | --- | --- |
| `swift.entry` | Main entry record | `record`, `vaddr`, `flags` and `kind` from `__swift5_entry`. Known kinds are `@main` and `top_level`. |
| `swift.image` | Objective-C image info | `objc_imageinfo`, `flags`, `abi` and optional `compiler_hint`. The hint gives major and minor versions only. |
| `swift.async.<va>` | Function | `role` from `__swift_as_entry`, `__swift_as_ret` or `__swift_as_cont`. Conflicts give `shared`. A verified direct call can also supply `descriptor`, `resume` and `tail`. |
| `swift.descriptor.<va>` | Async function pointer | `entry` and `context_size` in bytes. Follow the caller's `descriptor` here to find its callee. |
| `swift.type.<va>` | Nominal type descriptor | `accessor` points to the type metadata accessor in code. |
| `swift.generic.<va>` | Nominal type descriptor | `parameters`, `requirements`, `key_arguments`, `flags`, `parameter.<i>.flags` and `requirement.<i>.{record,flags,protocol}` when available. |
| `swift.protocol.<va>` | Protocol descriptor | `constraints`, `requirements`, `slot.<n>.kind` and `slot.<n>.flags`. |
| `swift.conformance.<va>` | Conformance descriptor | `protocol`, `type`, `table` and `slot.<n>` for verified local callable targets. |
| `swift.associated.<va>` | Associated type descriptor | `type`, `protocol`, `count`, `member.<i>.name` and `member.<i>.type`. |
| `swift.capture.<va>` | Capture descriptor | `count`, `sources`, `bindings`, `field.<i>.{typeref,type,storage}` and `source.<i>.{typeref,expression}`. Storage is reported for recognized weak forms. |
| `swift.coroutine.<va>` | Method or override record | `kind` is `read` or `modify`. `entry` is the accessor address. A verified adjacent continuation adds `resume`. |

Indices `i` start at zero. Witness slots `n` start at one because the first
word of the table points back to its conformance. Base protocols and
associated metadata occupy slots too. Preserve every matching slot when a
function implements several requirements. Conditional and resilient records
need additional evidence before a call can be assigned a concrete receiver.

## Interpreting control flow

A missing key means that the loader could not establish the fact. For example,
the async call recognizer requires an allocation from the descriptor's size,
a linked parent and continuation, and a tail branch to the listed entry.
A plausible offset and size alone are insufficient. Named symbols retain
their linker names even when the loader records an async role.

For a function using `afc swift`, `afcrj` includes the optional indirect result
location `sret` and async context location `async`. Check their use in the
function before assigning a role to a value. Neither location consumes a
positional argument.

For ARM64 relative switches, compare `switch_op.amount` from `abj` with the
number of cases recovered. A truncated table can have a proven bound and
fewer recovered labels. Repeated destinations can represent distinct cases.
