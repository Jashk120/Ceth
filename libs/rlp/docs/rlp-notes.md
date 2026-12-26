# `append_header` — notes

Detailed walkthrough of `append_header` in
[`rlp.cpp`](../src/rlp.cpp). The code itself carries only short comments;
the full trace lives here.

## Purpose

Writes the RLP **header** into `out` — only the header, not the payload.

- `out` — a `Bytes` vector being built.
- `len` — number of bytes in the payload.
- `base` — starting prefix: `0x80` for strings, `0xC0` for lists.

## The two cases

- **Short** (`len <= 55`): one header byte, `base + len`. The length fits
  directly in the header.
- **Long** (`len > 55`): two parts — a header byte `base + 55 + n` saying
  "the next `n` bytes describe the length", followed by the length itself
  in big-endian bytes.

## Worked example: `len = 300`, string (`base = 0x80`)

```
300 in hex   = 0x012C
Header bytes = B9 01 2C

B9     = length-of-length form: next 2 bytes describe the payload length
01 2C  = 300 in big-endian
```

Short-form example: `len = 5`, `base = 0x80` → `0x80 + 5 = 0x85`, so the
decoder reads "the next 5 bytes are the string".

## Converting the length to big-endian

`be` is a zero-filled array of `sizeof(size_t)` bytes (8 on 64-bit).
`n` counts how many bytes `len` actually needs (300 → 2 bytes: `01 2C`).

Each loop round extracts the lowest byte and stores it one slot further
left, i.e. filling right-to-left so the final order is big-endian:

| Step | `v & 0xff` | `++n` | Index `8 - n` | `be` after storing | `v >>= 8` |
|------|-----------|-------|---------------|--------------------|----------|
| start | — | 0 | — | `00 00 00 00 00 00 00 00` | `0x012C` |
| 1 | `0x2C` | 1 | 7 | `00 00 00 00 00 00 00 2C` | `0x01` |
| 2 | `0x01` | 2 | 6 | `00 00 00 00 00 00 01 2C` | `0` (loop ends) |

`2C` was extracted first but stored last, so the meaningful bytes read
`01 2C` — big-endian, as required.

## Long header byte and appending the length

```
header = base + 55 + n = 0x80 + 55 + 2 = 0xB9
```

Adding 55 moves past the prefix range reserved for short lengths, into
the long-length range. `push_back(0xB9)` appends that one byte.

Then only the significant `n` bytes are copied — the range
`[be.end() - n, be.end())`, i.e. `[01, 2C]`; the leading zeros are skipped:

```
before insert: out = [B9]
after insert:  out = [B9, 01, 2C]
```
