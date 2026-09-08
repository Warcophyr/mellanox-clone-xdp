# inline-clone

Port of `tx_metadata_flow.bpf.c` from the A-XDP tree: clone a packet with
`XDP_CLONE_TX(n)` and give every copy an **inline header** of its own, which the
NIC pushes in front of it. The packet is never copied or moved to make room —
the header is written into the metadata area in front of the packet and handed
to the hardware as the WQE's inline header.

## This is a test program

It is kept close to the original, so it inherits the original's two rough
edges. Both are deliberate; do not "fix" them here, that is what the
measurement variant is for (see the bottom of this file).

- **It never looks at the packet**, so it clones *everything* that arrives on
  the interface — ARP, LLDP, whatever else is on the wire.
- **It pushes rather than replaces**: nothing is dropped off the front, so the
  frames that leave are `HDR_LEN` bytes longer with a synthetic
  `'a','b','c',…` prefix sitting in front of the Ethernet header. They are not
  well-formed Ethernet frames and a peer's NIC will most likely filter them.

Point it at a test interface, look at the result in a capture, and move on.

## What happens to a packet

With `n_clone = 2`, one incoming packet becomes three frames, each with a
header of its own:

```
originale  clone_id 0  → header 'a','b','c',…  → XDP_CLONE_TX(2)
copia 1    clone_id 1  → header 'b','c','d',…  → XDP_TX
copia 2    clone_id 2  → header 'c','d','e',…  → XDP_TX
```

## No page per copy

Stamping the descriptor on the **original** is what asks the driver for the
shared-page path: it says *my copies differ only in what they write to
data_meta*. The driver then emits all three frames out of that one page — no
page allocation and no 320-byte memcpy per copy.

It works because the header is copied into the WQE by
`mlx5e_xmit_xdp_frame()` before the next run comes round to overwrite the
metadata: one metadata area, reused, with each header already safe inside its
own WQE. Which is also why there is no ceiling here on the header size or the
copy count — only one header exists at a time.

The bargain is that the program must touch **nothing but the metadata**. Every
emission points at the same page and the DMA is asynchronous, so editing the
packet on one copy would change the frames already queued for the others.
Nothing in the kernel is at risk — the page and the references belong to the
driver — but the frames would be garbage. `bpf_xdp_adjust_head()` counts as
editing the packet: its memmove of the metadata lands on the packet's first
bytes. That is why this program pushes and cannot replace.

Leave the stamp off the original and the driver falls back to giving every copy
a page and a byte copy of the packet, which is what a program that rewrites the
packet per copy needs — `../clone-tx` and `../clone-kfunc` are that shape, and
they keep the old path untouched.

## The two things that changed from the original

Both forced by this branch, not chosen:

| | A-XDP tree | here |
|---|---|---|
| telling an original from a copy | the driver publishes a 24-byte RX metadata block before *every* run; the clone id is word 5, and an original is the one whose word 5 is 0 | there is no such block: the driver puts 4 bytes in front of a copy and nothing in front of an original, so an original is identified by the metadata **not being there** |
| widening the metadata area | starts at 24 bytes, which already holds descriptor + 12-byte header, so `stamp_tx()` widens by **0** | starts at 4, so it widens by **20** |

Everything else is the original: no parsing, push rather than replace, the
`'a' + i + clone_id` header, the `0x0a0a0a0a` tag.

`axdp_tx.h` carries both spellings of the helpers — `axdp_stamp_tx()` and the
A-XDP tree's `stamp_metadata_hdr()` — so a program written against either
header builds here unchanged. The wire format is the same either way; the
descriptor is three words at `data_meta`:

| word | contents |
|---|---|
| 0 | `flow_table_metadata` tag, network order |
| 1 | `inline_hdr_size`: bytes of header, placed at `data_meta + 12` |
| 2 | `AXDP_TX_MAGIC` — what makes the descriptor opt-in |

## Requirements

- the patched `mlx5_core` from this tree, **loaded** (check
  `/sys/module/mlx5_core/srcversion` against the built `.ko` — `modinfo
  mlx5_core` reads the DKMS file on disk, not the running module);
- `rx_striding_rq off` — the `XDP_CLONE_*` actions only exist on the legacy-RQ
  path;
- `xdp_tx_mpwqe off`, or the header goes nowhere: an MPWQE session shares one
  eseg between many packets. The driver logs `XDP TX descriptor ignored,
  xdp_tx_mpwqe is on` if you forget;
- a NIC that does not demand a minimum inline header (`min_inline_mode ==
  MLX5_INLINE_MODE_NONE`, the usual case). Otherwise the driver refuses the
  header with `needs min_inline_mode NONE` and transmits plainly.

## Build and run

```bash
make                 # make DEBUG=1 to print the clone id of every packet
sudo ethtool --set-priv-flags <ifname> rx_striding_rq off
sudo ethtool --set-priv-flags <ifname> xdp_tx_mpwqe off
sudo ./xdp_inline_clone <ifname> [n clones]
```

`n clones` defaults to 2 and is capped at 64 (`MLX5E_MAX_XDP_CLONES`).
`DEBUG=1` output goes to `/sys/kernel/debug/tracing/trace_pipe`; at line rate
it will drown the buffer, which is another reason this is a bench-top program.

## Limits

- header ≤ 64 bytes (`MLX5E_XDP_MAX_INLINE`), and the metadata area has to hold
  descriptor + header in a multiple of four bytes;
- the tag in word 0 is inert here — nothing on this branch installs TX
  flow-table rules to match on it. It reaches the hardware and shows up in a
  WQE dump, no more;
- one program run per copy stays: it is what writes that copy's header. Only
  the page and the memcpy go away;
- at most `MLX5E_MAX_XDP_CLONES` (64) copies, which is also why
  `MLX5E_PAGECNT_BIAS_MAX` was raised from `PAGE_SIZE / 64` to `PAGE_SIZE / 32`
  — the shared page hands one reference to the SQ per emission, 65 of them at
  full fanout.

## If you want numbers instead of a demonstration

Use `microbenchmark/apps/inline-xdp-clone`. Same mechanism, but it filters the
traffic, and its header is a byte-identical copy of the packet's own MAC pair
with the packet shortened by as much — so the frame that leaves is exactly the
frame `xdp-clone` would have sent. Same bytes on the wire, same fanout, and the
difference in the numbers is the cost of the mechanism rather than of a
different workload.
