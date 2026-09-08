// do not change the order of the include
#define BPF_NO_GLOBAL_DATA
#include <linux/bpf.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>

#include "axdp_tx.h"

/* Value of the duplication action, defined here so that this example builds
 * against stock headers too.
 */
#define ACT_CLONE_TX 6
#define XDP_CLONE_TX(num_copy) (((int)(num_copy) << 5) | (int)ACT_CLONE_TX)

#define UDP_PORT 8901

/* Bytes of inline header each copy asks the NIC to put in front of it: the 12
 * bytes of an Ethernet destination + source MAC pair.
 *
 * The metadata area has to hold the descriptor and the header, and
 * bpf_xdp_adjust_meta() only accepts a width that is a multiple of four, which
 * AXDP_TX_DESC_LEN + HDR_LEN is.
 */
#define HDR_LEN 12
#define META_NEED (AXDP_TX_DESC_LEN + HDR_LEN)

/* 1 = replace. bpf_xdp_adjust_head() drops the packet's own first HDR_LEN
 *     bytes, so the frame keeps its original length and the inline header
 *     takes the place of the original MAC pair: every copy leaves with a
 *     destination MAC of its own, and not one byte of the packet was copied or
 *     moved to make it happen.
 * 0 = push. The frame leaves HDR_LEN bytes longer, with the original MAC pair
 *     still sitting behind the new one. Handy to see the push on its own in a
 *     capture, but the result is not a well-formed Ethernet frame.
 */
#define MODE 1

/* The flow_table_metadata tag stamped alongside the header, in network order.
 * Nothing on this branch installs TX flow rules to match on it, so for now it
 * only shows up in a WQE dump.
 */
#define TX_TAG 0x0a0a0a0au

__u64 n_clone = 4;

SEC("xdp")
int xdp_inline_clone(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  void *data_meta = (void *)(long)ctx->data_meta;
  struct ethhdr *eth = data;
  struct iphdr *iph;
  struct udphdr *udph;
  __u32 ip_hdr_len;
  __u32 clone_id;
  __u8 hdr[HDR_LEN];
  void *meta;

  if ((void *)(eth + 1) > data_end)
    return XDP_PASS;

  if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
    return XDP_PASS;

  iph = (void *)(eth + 1);
  if ((void *)(iph + 1) > data_end)
    return XDP_PASS;

  if (iph->protocol != IPPROTO_UDP)
    return XDP_PASS;

  ip_hdr_len = iph->ihl * 4;
  udph = (void *)iph + ip_hdr_len;
  if ((void *)(udph + 1) > data_end)
    return XDP_PASS;

  if (bpf_ntohs(udph->dest) != UDP_PORT)
    return XDP_PASS;

  /* The copy index sits in the four bytes in front of the data, and it is only
   * there on a copy. The patched verifier wants exactly this comparison before
   * a clone action anyway: it is what proves this run is looking at an
   * original and not at one of its own copies -- see check_xdp_clone_retval().
   */
  if (data_meta + AXDP_CLONE_META_SIZE > data)
    return XDP_CLONE_TX(n_clone);

  __builtin_memcpy(&clone_id, data_meta, sizeof(clone_id));

  /* Build the header before touching the metadata area: it is assembled out of
   * the packet's own MAC pair, with the copy index in the low byte of the
   * destination address, so that each copy leaves for a destination of its
   * own.
   */
  __builtin_memcpy(hdr, eth, HDR_LEN);
  hdr[ETH_ALEN - 1] = (__u8)clone_id;

  /* Widen the metadata area from the four bytes the driver published to
   * descriptor + header. Whatever is to be read out of the driver's metadata
   * has to be read before this: the header written below lands on top of it,
   * and the offsets of the block are relative to data_meta.
   */
  if (bpf_xdp_adjust_meta(ctx, -(int)(META_NEED - AXDP_CLONE_META_SIZE))) {
    bpf_printk("inline-clone: bpf_xdp_adjust_meta failed\n");
    return XDP_DROP;
  }

  /* Every pointer taken before that call is stale now. */
  data = (void *)(long)ctx->data;
  meta = (void *)(long)ctx->data_meta;
  if (meta + META_NEED > data) {
    bpf_printk("inline-clone: metadata area narrower than %d bytes\n",
               META_NEED);
    return XDP_DROP;
  }

  /* The header goes *after* the descriptor. Writing it at offset 0 would
   * overwrite the descriptor itself.
   */
  __builtin_memcpy(meta + AXDP_TX_DESC_LEN, hdr, HDR_LEN);

  if (axdp_stamp_tx(ctx, TX_TAG, HDR_LEN))
    return XDP_DROP;

#if MODE
  /* Replace: give up the packet's own MAC pair, the inline header takes its
   * place. bpf_xdp_adjust_head() carries the metadata along, so the descriptor
   * still ends up META_NEED bytes in front of the new data.
   */
  if (bpf_xdp_adjust_head(ctx, HDR_LEN)) {
    bpf_printk("inline-clone: packet too short to replace %d bytes\n",
               HDR_LEN);
    return XDP_DROP;
  }
#endif

  return XDP_TX;
}

char LICENSE[] SEC("license") = "GPL";
