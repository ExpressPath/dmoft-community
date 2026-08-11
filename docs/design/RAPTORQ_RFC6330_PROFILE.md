# DMOFT RFC 6330 RaptorQ profile design

Status: experimental integration contract; not a claim that the package ships a
conformant RaptorQ codec.

This document is the algorithm and wire-contract layer. The executable adapter
is documented separately in `docs/implementation/RAPTORQ_ADAPTER.md`.

## Goal

DMOFT must be able to replace `DMOFT-XF1` with an independently validated RFC
6330 implementation without changing encryption, frame-local Reed-Solomon FEC,
or optical rendering. The RaptorQ code remains an outer erasure code and never
provides authenticity.

## Constrained profile

DMOFT derives the RFC 6330 Object Transmission Information (OTI) from fields
already carried by the protected frame header.

| RFC 6330 value | DMOFT source | Constraint |
| --- | --- | --- |
| `F` transfer length | `object_length` | `1..2^32-1` and receiver resource limit |
| `T` symbol size | `symbol_size` | `64..4096`, multiple of 16 |
| `Z` source blocks | `source_block_count` | `1..255` |
| `N` sub-blocks | fixed profile value | `1` |
| `Al` alignment | fixed profile value | `4` |
| FEC Encoding ID | fixed by RFC 6330 | `6` |

The current DMOFT object-length ceiling is a strict subset of RFC 6330's
40-bit `F` range. Fixing `N=1` intentionally excludes the RFC's non-contiguous
sub-block layout until real-device memory measurements justify it.

The RFC payload ID is represented by existing header fields, with stricter
RaptorQ bounds:

- source block number (`SBN`): 8 bits;
- encoding symbol identifier (`ESI`): 24 bits;
- source symbols: `ESI = 0..K-1`;
- repair symbols: `ESI >= K`.

## Parameter derivation

Let `Kt = ceil(F / T)`. Select the smallest source-block count that satisfies
both the configured receiver limit and the RFC maximum extended source-block
size:

```text
K_limit = min(configured_maximum_symbols_per_block, 56403)
Z = ceil(Kt / K_limit)
require 1 <= Z <= 255
```

Apply RFC 6330 `Partition[I, J]` to `Partition[Kt, Z]`:

```text
IL = ceil(I / J)
IS = floor(I / J)
JL = I - IS * J
JS = J - JL
```

The first `JL` source blocks contain `IL` symbols and the remaining `JS`
blocks contain `IS` symbols. With `N=1`, each source symbol is a contiguous
`T`-octet slice and only the final source symbol is zero padded.

## Backend trust boundary

The DMOFT adapter owns:

- parameter and resource-limit validation;
- OTI and payload-ID serialization;
- systematic-symbol consistency checks;
- duplicate and processed-symbol limits;
- optical frame bundling and session binding.

The injected backend owns only RFC 6330 intermediate-symbol generation and
decoding. A backend must identify FEC Encoding ID 6 and expose bounded encoder
and decoder sessions. DMOFT fails closed when no backend is installed or when a
backend returns malformed sizes, non-systematic source symbols, or an object of
the wrong length.

## Activation gates

`RAPTORQ_RFC6330` must not become the default until all gates pass:

1. RFC 6330 parameter and example vectors;
2. byte-for-byte symbol interoperability with two independent implementations;
3. reconstruction under loss, duplication, reordering, and malformed symbols;
4. peak-memory and CPU limits on supported devices;
5. dependency license and supply-chain review;
6. authenticated-throughput improvement over XF1 on the physical benchmark matrix.

Until then, the wire identifier is experimental and callers must inject a
backend explicitly.
