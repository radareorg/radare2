# VLIW packets in radare2 and r2dq

One execution packet occupies one `RAnalOp`. Its address, size and bytes
describe the whole encoding. Instruction counts, stepping and basic block
boundaries follow packets. The slot list is available as `opex.packet` in
`aoj`, `pdj`, `pdfj` and `agfj`.

## Decoder coverage

Run `r2 -NNq -c La -` for the installed built-ins. The
[default configuration](../dist/plugins-cfg/plugins.def.cfg) includes the
following backends. Capstone and GPL build options affect availability.

| Decoder | Boundaries and metadata | Executable semantics |
| --- | --- | --- |
| [KVX](../libr/arch/p/kvx/plugin.c) | KV3 packets up to eight words and six issue positions. Extension words stay with their owning slot. The branch target is relative to the packet start. | Copies, constants, selected 64-bit arithmetic and logic, simple loads and stores, link transfers, returns and zero tests. The [pseudo plugin](../libr/arch/p/kvx/pseudo.c) keeps assignments together in `parallel { ... }`. |
| [Xtensa](../libr/arch/p/xtensa/plugin.c) | Both bundled eight-byte FLIX formats, including a 35-bit branch slot. The decoder uses the generated ISA operand and relocation functions. | Integer add, subtract, and, or, xor, nop and wide zero and nonzero branches. Scalar instructions use the existing path. |
| [TMS320 C64x](../libr/arch/p/tms320/plugin.c) | Capstone 5 standard 32-bit words. Set `cfg.bigendian` for big-endian input. Bit 0 joins the next word. An execute packet may cross a 32-byte fetch boundary. | Exposes unit, cross path, predicates, available memory details and known delay cycles. A one-word packet retains top-level operands. Timing is unmodeled. |
| [TMS320 GNU C6x](../libr/arch/p/tms320/plugin_gnu.c) | `-a tms320.gnu -e asm.cpu=c6x` uses aligned fetch headers and compact p-bits, reports register directions and the first and last cycles of operand accesses. | Unmodeled. Decode from the containing image so the header is available. The reader can request 64 bytes of lookahead to cover two fetch packets. |

The optional Hexagon decoder in `radare2-extras/libr/arch/hexagon` uses
[Hexagon parse bits](https://docs.qualcomm.com/doc/80-N2040-33/80-N2040-33_REV_E_Qualcomm_Hexagon_V60_V61_ProgrammerS_Reference_Manual.pdf#page=169).
Rebuild it against the packet-aware r2 headers. It distinguishes duplex
halves, records new predicates, links known equality producers, and lifts
register moves, adds, nops, register jumps and selected compare-and-branch
pairs. Duplex effects and general new-value forwarding remain unmodeled.
See the [optional tests](../test/db/extras/anal/hexagon).

The C55x family and other GNU parallel forms retain their existing handling.
ELF recognition alone does not provide an IA-64 or Blackfin decoder.

## Operation contract

An illustrative `aoj` record for two KVX copies that swap `r0` and `r1` follows.
The parent owns the exact contiguous bytes. Slots have identities within it,
including when several slots share a byte or have no independent address.

```json
{
  "addr": 0, "size": 8, "bytes": "010000ea0000046a", "delay": 0,
  "type": "unk", "esil": "r1,NUM,r0,NUM,r1,=,r0,=",
  "opex": {
    "packet": {
      "version": 1, "modeled": true,
      "slots": [
        {
          "unit": "alu0", "bits": [[0, 32]], "mnemonic": "copyd", "type": "mov",
          "operands": [{"type":"reg","value":"r0","rw":2}, {"type":"reg","value":"r1","rw":1}]
        },
        {
          "unit": "alu1", "bits": [[32, 32]], "mnemonic": "copyd", "type": "mov",
          "operands": [{"type":"reg","value":"r1","rw":2}, {"type":"reg","value":"r0","rw":1}]
        }
      ]
    }
  }
}
```

Use the packet address and slot array index together for provenance. Each
`bits` pair gives an offset and width, counting from the least significant
bit of the first byte in memory. An instruction may span discontiguous
words. Units, predicates, operands and timing are optional. Register names
follow the decoder profile where available. Operand `rw` is 1 for read, 2
for write and 3 for both. An operand with `forwarded: {slot, result}` reads
a result produced in this packet. Preserve hex immediate strings exactly.

A modeled packet has a complete ESIL lift for the supported operations.
Consumers should require version 1, valid slot ranges, matching parent
bytes and size, and a complete ESIL parse. For `modeled: false` preserve
known control flow and an unknown effect. Never execute a subset of slots.
A transfer can share a packet with other effects. KVX conditional branches
fall through at `addr + size`. Conflicting transfers have no single proven
parent target.

The TI [CPU reference](https://www.ti.com/lit/ug/spru732j/spru732j.pdf#page=65)
distinguishes issue groups from result availability. Slot `delay_cycles`
and `nop_cycles` are cycle counts. GNU operand `cycles` and `high_cycles`
are inclusive ranges starting at E1. The generic `delay` field counts
whole delayed instructions. TI control flow still needs a cycle-aware
pass to recover the exact effects and successor after delayed transfers.

## C API and consumers

- [RAnalOp](../libr/include/r_anal/op.h) keeps its existing layout. A
  negative `vliw` is the negated embedded slot count. Positive values keep
  the legacy multi-row brace convention. [ao and aoj](../libr/core/cmd_anal.inc.c)
  label that positive value `vliw` separately from the instruction ID.
- Ask for `R_ARCH_OP_MASK_OPEX` to get operand details or
  `R_ARCH_OP_MASK_PACKET` for packet details only. Request
  `R_ARCH_OP_MASK_ESIL` independently for the executable expression.
  [JSON disassembly](../libr/core/disasm.c) requests the packet mask.
  [pdc](../libr/core/p/pseudo/pdc_opt.c) treats the group as a barrier.
  For a parallel conditional transfer it saves the decision alongside
  the other assignments before following the selected edge.
- In r2dq, `src/r2/RadareInterface.ts` types the packet.
  `Radare2Client.ts` combines graph operations with matching `aoj` or
  native `analysis.operands()` rows. `CFGNormalizer.ts` avoids fetching a
  new block inside an existing packet. `InstructionPacket.ts` guards
  `RegisterInputs.ts` and `IRBuilder.ts` against incomplete lifts.
  `EsilParser.liftAll` snapshots values before writes. For a transfer,
  r2dq separates preceding effects into a zero-length IR instruction at
  the same address. See `test/packet-test.ts` in r2dq.

## NVIDIA SM110

The `ptx` plugin decodes [SM110 SASS](../libr/arch/p/ptx/sass.inc.c) as
individual 16-byte SIMT instructions. For recognized forms, inspect
`aoj` under `opex.simt` for the execution predicate, target predicate,
memory space, uniform register and schedule. The [control encoding](https://github.com/sunnypatell/basalt)
is inferred from Blackwell SASS. Retain the raw high 23 bits alongside
the decoded stall, yield bit, read and write barrier indices, wait mask
and reuse mask. These fields describe scheduling within the GPU execution
model. They do not form a VLIW packet or simulate warp divergence.

## Verification

Run the following from the radare2 checkout after building r2 and r2dq.

```sh
r2 -NNq -a kvx -b 64 -c 'aei;aer r0=1;aer r1=2;aes;aer r0;aer r1' hex://010000ea0000046a0000d00f
r2 -NNq -a kvx -b 64 -i ../r2dq/r2dq.r2.js -c 'af;pdq' hex://010000ea0000046a0000d00f
r2 -NNq -c 'af @ 0x4c8;afbj @ 0x4c8;aoj @ 0x4dc;aoj @ 0x510;aoj @ 0xf60' test/bins/kvx/bin/hello.kv3
```

One step swaps `r0` and `r1`. The decompiled function returns its second
argument. In the ELF fixture at `0x4dc` the load must use the incoming
`r12` before the stack pointer advances by 32, as specified by the
[KV3 manual, section 1.3.3](https://docs.alexrp.com/kvx/kv3_v2.pdf#page=39).
The 28-byte packet at `0x510` has slot byte offsets `[0]`, `[4,12,16]` and
`[8,20,24]`. The packet at `0xf60` occupies 32 bytes.

For the testbins fixture at revision `b6d96ec`, independently scanning
bit 31 of each word in `.text` yields 4,173 packet boundaries. All 4,173
match `pDj 0x6b38 @ 0x4c8`, including their bytes. The current decoder
marks 2,646 of those packets modeled. This is coverage of that fixture,
including padding, and does not measure ISA coverage.

Regression cases cover [KVX analysis](../test/db/anal/kvx),
[KVX execution](../test/db/esil/kvx), [Xtensa](../test/db/anal/xtensa),
[C64x](../test/db/anal/tms320.c64x_32), [GNU C6x](../test/db/anal/tms320.gnu.c6x)
and [SM110](../test/db/anal/sass).
