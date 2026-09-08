# inline-clone

`XDP_CLONE_TX` plus a **WQE inline header**: the original packet is duplicated,
and every copy leaves the wire with a header of its own that the *NIC* puts in
front of it. No copy of the packet is made in software to do it — the header is
written into the metadata area in front of the packet, and the driver hands it
to the hardware as the WQE's inline header.

Ported from `tx_metadata_flow.bpf.c` in the A-XDP tree.

## How it works

A program that returns `XDP_TX` can ask for a TX offload by stamping three
words at `data_meta` (`axdp_tx.h`, driver side in
`mellanox-out-of-tree-clone/mlx5/core/en/xdp.h`):

| word | contents |
|---|---|
| 0 | `flow_table_metadata` tag, network order — what TX flow rules match on |
| 1 | `inline_hdr_size`: bytes of inline header, placed at `data_meta + 12` |
| 2 | `AXDP_TX_MAGIC` — what makes the descriptor opt-in |

`mlx5e_xdp_read_tx_desc()` reads that back after the program returns and
`mlx5e_xmit_xdp_frame()` copies the header into `eseg->inline_hdr`, sizing the
WQE for it. The NIC **prepends** the inline header to the DMA'd packet, so:

- header alone → the header is **pushed** in front of the packet, which stays
  exactly where it is;
- header + `bpf_xdp_adjust_head(ctx, hdr_len)` → the first `hdr_len` bytes are
  left out of the DMA, so the header **replaces** them and the frame keeps its
  original length.

This example takes the second route (`#define MODE 1`). Its 12-byte header is
the packet's own destination + source MAC pair with the copy index written into
the low byte of the destination, so every copy goes out to a different unicast
MAC, and the frame is a well-formed Ethernet frame that a peer will accept.
`MODE 0` pushes instead, which is useful to see the push on its own in a
capture but leaves a frame with two MAC pairs in it.

The flow of a packet is:

```
original run   ctx->data_meta == ctx->data      -> XDP_CLONE_TX(n_clone)
copy i run     4 bytes of metadata = i          -> stamp header, XDP_TX
```

The copy index has to be read **before** `bpf_xdp_adjust_meta()` widens the
metadata area: the header is written on top of those four bytes.

The original of a clone batch is transmitted plainly. The driver writes the
copy count into the same four bytes after the program returns, which takes any
descriptor the original stamped away — so stamp on the copies, which is where
per-copy headers belong anyway.

## Requirements

- the patched `mlx5_core` from this tree, **loaded**;
- the patched kernel with the `XDP_CLONE_*` actions — the verifier only accepts
  a clone action on a path that checked `ctx->data_meta` first, which is the
  `if` in this program;
- **`xdp_tx_mpwqe` off**, or the inline header goes nowhere:

  ```bash
  sudo ethtool --set-priv-flags <ifname> xdp_tx_mpwqe off
  ```

  The driver logs `XDP TX descriptor ignored, xdp_tx_mpwqe is on` if you forget.
- a NIC that does not demand a minimum inline header
  (`min_inline_mode == MLX5_INLINE_MODE_NONE`, which is the usual case). The
  driver refuses the header with `needs min_inline_mode NONE` otherwise, and
  transmits the packet plainly.

## Build and run

```bash
make
sudo ethtool --set-priv-flags <ifname> xdp_tx_mpwqe off
sudo ./xdp_inline_clone <ifname> [n clones]
```

`n clones` defaults to 4 and has to stay at or below 255, since the index goes
into one byte of the MAC address. Send UDP to port 8901 on that interface and
watch the copies leave with consecutive destination MACs.

`make DEBUG=1` turns the `bpf_printk()` calls on the refusal paths into
something you can read in `/sys/kernel/debug/tracing/trace_pipe`.

## Limits

- inline header ≤ 64 bytes (`MLX5E_XDP_MAX_INLINE`), and the metadata area has
  to be wide enough for descriptor + header, in multiples of four bytes;
- the tag in word 0 is inert on this branch: nothing here installs TX
  flow-table rules to match on it. It reaches the hardware —
  `eseg->flow_table_metadata` — and shows up in a WQE dump, no more than that.
