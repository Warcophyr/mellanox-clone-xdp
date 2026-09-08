#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "axdp_tx.h"

/* Port of tx_metadata_flow.bpf.c from the A-XDP tree: clone a packet and give
 * every copy an inline header of its own, pushed by the NIC.
 *
 * Kept close to the original, which means it is a *test* program and not a
 * useful one. It never looks at the packet, so it clones everything that
 * arrives on the interface; and it pushes the header without dropping anything
 * off the front, so the frames that leave are HDR_LEN bytes longer, with a
 * synthetic prefix sitting in front of the Ethernet header. Point it at a test
 * interface, not at one you need.
 *
 * Two things had to change from the original, and both are forced by this
 * branch rather than chosen:
 *
 *   - How an original is told from a copy. There, the driver publishes a
 *     24-byte RX metadata block before *every* run and the clone id is word 5
 *     of it, so an original is the one whose word 5 reads 0. Here there is no
 *     such block: the driver puts AXDP_CLONE_META_SIZE bytes in front of the
 *     data of a copy and nothing at all in front of an original, so what
 *     identifies an original is the metadata not being there.
 *
 *   - How much the metadata area has to grow. There it starts out 24 bytes
 *     wide, which already holds the descriptor plus a 12-byte header, so
 *     stamp_tx() widens it by zero. Here it starts at 4, so it widens by 20.
 *
 * Everything else is the original: no parsing, push rather than replace, the
 * synthetic 'a' + i + clone_id header, the 0x0a0a0a0a tag.
 */

#define __XDP_CLONE_TX 6
#define XDP_CLONE_TX(num_copy) (((int)(num_copy) << 5) | (int)__XDP_CLONE_TX)

#define HDR_LEN 12
#define META_NEED (AXDP_TX_DESC_LEN + HDR_LEN)

/* flow_table_metadata tag, as in the original. Nothing on this branch installs
 * TX flow rules to match on it, so it goes no further than
 * eseg->flow_table_metadata and a WQE dump.
 */
#define TX_TAG 0x0a0a0a0a

/* The original hardcodes XDP_CLONE_TX(2); here the count comes from the loader,
 * like in the other examples. */
__u64 n_clone = 2;

/* Clone id: 0 for an original, i for the i-th copy. Read it *before* any
 * bpf_xdp_adjust_meta() -- the header written below lands on top of these very
 * bytes.
 */
static __always_inline __u32 read_clone_id(struct xdp_md *ctx) {
  void *data_meta = (void *)(long)ctx->data_meta;
  void *data = (void *)(long)ctx->data;

  /* No metadata in front of the data: this is the original. */
  if (data_meta + AXDP_CLONE_META_SIZE > data)
    return 0;

  return *(__u32 *)data_meta;
}

/* Fill the inline header and stamp the descriptor, as stamp_tx() does in the
 * original. Returns 0, or -1 if the request does not fit.
 */
static __always_inline int stamp_tx(struct xdp_md *ctx, __u32 clone_id,
                                    __u32 cur_meta) {
  __u8 *data_meta;
  __u8 *pkt;
  void *data_end;

  /* Widen the metadata area to descriptor + header. @cur_meta is how wide it is
   * on entry: nothing on an original, AXDP_CLONE_META_SIZE on a copy. Constant
   * at both call sites on purpose -- bpf_xdp_adjust_meta() with a variable
   * delta would make the patched verifier treat the metadata as unknown, and
   * refuse the clone action below.
   */
  if (bpf_xdp_adjust_meta(ctx, -(int)(META_NEED - cur_meta))) {
    bpf_printk("inline-clone: bpf_xdp_adjust_meta failed\n");
    return -1;
  }

  /* Every pointer taken before that call is stale now. */
  pkt = (void *)(long)ctx->data;
  data_end = (void *)(long)ctx->data_end;
  data_meta = (void *)(long)ctx->data_meta;

  if ((void *)data_meta + META_NEED > (void *)pkt) {
    bpf_printk("inline-clone: no meta space\n");
    return -1;
  }
  if ((void *)(pkt + HDR_LEN) > data_end) {
    bpf_printk("inline-clone: packet shorter than the header\n");
    return -1;
  }

  /* The header goes *after* the descriptor. At offset 0 it would overwrite the
   * descriptor itself.
   */
#pragma unroll
  for (int i = 0; i < HDR_LEN; i++)
    data_meta[AXDP_TX_DESC_LEN + i] = 'a' + i + clone_id;

  return stamp_metadata_hdr(ctx, TX_TAG, HDR_LEN);
}

SEC("xdp")
int xdp_inline_clone(struct xdp_md *ctx) {
  __u32 clone_id = read_clone_id(ctx);

#if DEBUG
  bpf_printk("inline-clone: clone_id %u\n", clone_id);
#endif

  /* Stamping the original is what asks the driver for the shared-page path: it
   * says "my copies differ only in what they write to data_meta", so the driver
   * emits them all out of this one page -- no page allocation and no memcpy per
   * copy, and no ceiling on the header size or the copy count. Leave the stamp
   * out and the driver falls back to giving every copy a page of its own, which
   * is what a program that rewrites the packet per copy needs.
   *
   * The bargain: from here on this program must touch nothing but the metadata.
   * Every emission points at the same page and the DMA is asynchronous, so
   * editing the packet on one copy would change the frames already queued for
   * the others. bpf_xdp_adjust_head() counts as editing the packet -- its
   * memmove of the metadata lands on the first bytes of it -- so this is a push
   * and cannot become a replace.
   */
  if (clone_id == 0) {
    if (stamp_tx(ctx, clone_id, 0) < 0)
      return XDP_DROP;
    return XDP_CLONE_TX(n_clone);
  }

  if (stamp_tx(ctx, clone_id, AXDP_CLONE_META_SIZE) < 0)
    return XDP_DROP;

  return XDP_TX;
}

char _license[] SEC("license") = "GPL";
