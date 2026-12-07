# Packing counter calldata without an EVM change

`PackedCounterService` is an opt-in wire-format variant of the counter demo. It
takes a byte opcode, a byte operand length and the shortest big-endian nonzero
operand. It retains the full uint256 range, rejects noncanonical encodings and
overflow/underflow, and uses the same nonce, expiry, domain and exact-byte
signature checks. Signed bytes are bound to the service instance. There is no
automatic format detection or fallback.

Eight alternating ADD 7 and SUB 3 actions authorized once with the same ML-DSA-44
expanded-key profile, local Anvil Osaka:

| | ABI words | Packed |
|---|---:|---:|
| Logical action payload | 512 bytes | 24 bytes |
| Full transaction calldata | 3,140 bytes | 2,660 bytes |
| Full receipt gas | 1,591,637 | 1,431,680 |

The sampled receipt dropped about 10%. This combines shorter calldata and the
difference in decoding and signed-message hashing; it is not a measured
change in the price of a read opcode. It includes the signature itself, which
does not get smaller. Saves 480 incl. ABI padding on these small amounts, not
a universal ratio. With long values the payload saving is smaller. No change
to the public/private proof formats or what can fit on Ethereum.

`npm test` includes canonical encoding, malformed/trailing bytes, full-width
values, overflow, and a cross-contract signature check. The original service
is still present. This is a research-only local demo.

## Decoder refinement

This version keeps the wire format unchanged. It reads the opcode, size,
and operands up to 30 bytes together in one decoder word. Full-width 31-
and 32-byte operands use a second read; the length check runs before the
operand is used. The original decoder remains solely in a test fixture
for same-input comparison.

For eight short actions, the decoder-only preview transaction gas estimate
fell from **32,079 to 30,700** (1,379 gas or 4.3%, including the same
transaction overhead on both sides). A differential test matches both
decoders at 1-, 30-, 31- and 32-byte operands. This does not remove more
transaction bytes, alter any signature, or demonstrate a separate 4.3%
saving on the end-to-end signed call.
