/*
 * Copyright (c) 2018, Mellanox Technologies. All rights reserved.
 *
 * This software is available to you under a choice of one of two
 * licenses.  You may choose to be licensed under the terms of the GNU
 * General Public License (GPL) Version 2, available from the file
 * COPYING in the main directory of this source tree, or the
 * OpenIB.org BSD license below:
 *
 *     Redistribution and use in source and binary forms, with or
 *     without modification, are permitted provided that the following
 *     conditions are met:
 *
 *      - Redistributions of source code must retain the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer.
 *
 *      - Redistributions in binary form must reproduce the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer in the documentation and/or other materials
 *        provided with the distribution.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#ifndef __MLX5_EN_XDP_H__
#define __MLX5_EN_XDP_H__

#include <linux/indirect_call_wrapper.h>
#include <net/xdp_sock.h>

#include "en.h"
#include "en/txrx.h"

#define MLX5E_XDP_MIN_INLINE (ETH_HLEN + VLAN_HLEN)

/* Largest program-supplied WQE inline header we accept. Keep in sync with
 * AXDP_TX_MAX_INLINE on the BPF side (examples/inline-clone/axdp_tx.h). A hard
 * ceiling anyway: the resulting WQE must still fit MLX5_SEND_WQE_MAX_WQEBBS.
 */
#define MLX5E_XDP_MAX_INLINE 64

/* ---- A-XDP TX descriptor -------------------------------------------------
 * A program that returns XDP_TX / XDP_CLONE_TX may ask for a TX offload by
 * stamping three words at data_meta (axdp_tx.h: axdp_stamp_tx()):
 *
 *   word 0  flow_table_metadata tag -> eseg->flow_table_metadata, which TX
 *           flow-table rules match on
 *   word 1  inline_hdr_size: bytes of WQE inline header sitting at
 *           data_meta + AXDP_TX_DESC_LEN
 *   word 2  AXDP_TX_MAGIC
 *
 * The point of the inline header is that the NIC *prepends* it to the DMA'd
 * packet: the packet itself is never copied or moved to make room. A program
 * pushes a header by writing it into its own metadata area, and turns the push
 * into a replace by dropping the same number of bytes off the front with
 * bpf_xdp_adjust_head().
 *
 * The magic word is what tells a stamped descriptor apart from unrelated
 * metadata -- the clone id this driver publishes, or whatever the program left
 * behind on a path that does not want a TX offload -- and
 * mlx5e_xdp_read_tx_desc() bounds inline_hdr_size. Do not remove either: an
 * unvalidated length here is copied straight into the WQ ring past
 * eseg->inline_hdr.start, i.e. kernel memory corruption.
 *
 * On the shared-page clone path (a descriptor stamped on the original of
 * XDP_CLONE_TX or XDP_CLONE_PASS) the same descriptor also shapes what goes up
 * the stack: an emission that is passed -- the original of XDP_CLONE_PASS, or
 * a copy returning XDP_PASS -- gets a copy of the frame with the header pushed
 * or replaced as it would be on the wire (en_rx.c: mlx5e_axdp_pass_skb()). A
 * program that wants the shared page but an untouched original stamps a
 * zero-length header (axdp_stamp_tag()).
 *
 * Only the regular-WQE TX path carries the descriptor. With xdp_tx_mpwqe on a
 * single-buffer packet goes through mlx5e_xmit_xdp_frame_mpwqe() instead,
 * which shares one eseg between many packets and so has nowhere to put it; it
 * warns once rather than ignoring the request quietly.
 *
 * Keep in sync with the BPF-side helpers in examples/inline-clone/axdp_tx.h.
 */
#define AXDP_TX_MAGIC      0xa7d9c0deu
#define AXDP_TX_DESC_WORDS 3
#define AXDP_TX_DESC_LEN   (AXDP_TX_DESC_WORDS * sizeof(u32))

/* Word 1 carries the header length and, in its top bit, what to do with it.
 *
 * Without AXDP_TX_REPLACE the NIC simply prepends the header: a push, and the
 * frame comes out inline_hdr_size bytes longer. With it, the driver also
 * advances the packet's DMA by inline_hdr_size, so the header stands in for the
 * packet's own first bytes and the frame keeps its length.
 *
 * A program can get the same effect on its own with bpf_xdp_adjust_head(), but
 * only where it is allowed to touch the packet. It is not on the shared-page
 * clone path -- adjust_head() memmoves the metadata, and that write lands on
 * the first bytes of a packet the other emissions are still queued against.
 * Hence the flag: it puts the shortening on the driver's side of the fence,
 * where it is one addition to a dseg and touches nothing.
 */
#define AXDP_TX_REPLACE    0x80000000u
#define AXDP_TX_SIZE_MASK  0x0000ffffu

/* Second flag in word 1: hand the header to the NIC through a *gather* entry
 * instead of inlining it into the WQE.
 *
 * The header is copied out of the metadata into a slot of the SQ's own header
 * ring (below), and the WQE gets one extra data segment pointing at that slot,
 * in front of the one pointing at the packet. The NIC then reads header and
 * packet as two pieces of one frame. Push and replace work exactly as they do
 * inline -- AXDP_TX_REPLACE still just advances the packet's dseg.
 *
 * Why the slot and not the metadata itself: on the shared-page clone path the
 * program runs again over the same page for the next emission and overwrites
 * data_meta, while the NIC reads a gather entry whenever it gets to the WQE.
 * The inline path is safe because the header is inside the WQE before the next
 * run; the gather path is safe because it is inside the slot before the next
 * run, and the slot belongs to the WQE until that WQE completes.
 *
 * What it buys over inline: headers up to MLX5E_XDP_MAX_GATHER instead of
 * MLX5E_XDP_MAX_INLINE, and a WQE that stays one WQEBB whatever the header
 * length (cseg + eseg + two dsegs = 4 DS = 64 bytes), where an inline header
 * of more than 18 bytes (2 in the eseg + 16 in one DS) makes it two. What it
 * costs: the same one memcpy per frame (into the slot instead of the WQE) and
 * one more PCIe read per frame for the slot. Whether it pays is for the
 * benchmarks to say, not this comment.
 */
#define AXDP_TX_GATHER     0x40000000u

/* The gather header ring: one MLX5E_XDP_GATHER_SLOT_SZ slot per WQEBB of the
 * SQ, so slot i belongs to whichever WQE starts at ring index i and is free
 * again exactly when that WQE has completed -- no bookkeeping of its own.
 * Allocated in pages (not one big DMA buffer, which at 32768 entries would be
 * 4 MiB of contiguous memory), each page mapped once at SQ open, DMA_TO_DEVICE.
 *
 * Only the SQ that carries XDP_TX for its RQ (c->rq_xdpsq) has one; the
 * descriptor never reaches the redirect or XSK SQs (xmit_data.meta_len is 0
 * there), and an SQ without a ring refuses AXDP_TX_GATHER.
 */
#define MLX5E_XDP_GATHER_SLOT_SZ   128
#define MLX5E_XDP_GATHER_SLOTS_PER_PAGE (PAGE_SIZE / MLX5E_XDP_GATHER_SLOT_SZ)
/* Largest header accepted with AXDP_TX_GATHER: one slot. Keep in sync with
 * AXDP_TX_MAX_GATHER in axdp_tx.h.
 */
#define MLX5E_XDP_MAX_GATHER       MLX5E_XDP_GATHER_SLOT_SZ

struct mlx5e_xdp_hdr_chunk {
	struct page *page;
	void        *va;	/* page_address(page), kept to skip it per frame */
	dma_addr_t   dma;
};

/* Is there a stamped descriptor in front of @xdp's data?
 *
 * A peek, not a read: mlx5e_xdp_read_tx_desc() consumes the magic, this leaves
 * it alone. Used on the original of a clone batch to find out, before anything
 * is allocated, whether the program is asking for copies that differ only in
 * their metadata -- see the XDP_CLONE_TX case in mlx5e_skb_from_cqe_linear().
 */
static inline bool mlx5e_axdp_desc_present(const struct xdp_buff *xdp)
{
	long meta_len = (char *)xdp->data - (char *)xdp->data_meta;

	if (meta_len < (long)AXDP_TX_DESC_LEN)
		return false;

	return ((const u32 *)xdp->data_meta)[2] == AXDP_TX_MAGIC;
}

#define MLX5E_XDP_INLINE_WQE_MAX_DS_CNT 16
#define MLX5E_XDP_INLINE_WQE_SZ_THRSD \
	(MLX5E_XDP_INLINE_WQE_MAX_DS_CNT * MLX5_SEND_WQE_DS - \
	 sizeof(struct mlx5_wqe_inline_seg))

struct mlx5e_xdp_buff {
	struct xdp_buff xdp;
	struct mlx5_cqe64 *cqe;
	struct mlx5e_rq *rq;
};

/* XDP packets can be transmitted in different ways. On completion, we need to
 * distinguish between them to clean up things in a proper way.
 */
enum mlx5e_xdp_xmit_mode {
	/* An xdp_frame was transmitted due to either XDP_REDIRECT from another
	 * device or XDP_TX from an XSK RQ. The frame has to be unmapped and
	 * returned.
	 */
	MLX5E_XDP_XMIT_MODE_FRAME,

	/* The xdp_frame was created in place as a result of XDP_TX from a
	 * regular RQ. No DMA remapping happened, and the page belongs to us.
	 */
	MLX5E_XDP_XMIT_MODE_PAGE,

	/* No xdp_frame was created at all, the transmit happened from a UMEM
	 * page. The UMEM Completion Ring producer pointer has to be increased.
	 */
	MLX5E_XDP_XMIT_MODE_XSK,
};

/* xmit_mode entry is pushed to the fifo per packet, followed by multiple
 * entries, as follows:
 *
 * MLX5E_XDP_XMIT_MODE_FRAME:
 *    xdpf, dma_addr_1, dma_addr_2, ... , dma_addr_num.
 *    'num' is derived from xdpf.
 *
 * MLX5E_XDP_XMIT_MODE_PAGE:
 *    num, page_1, page_2, ... , page_num.
 *
 * MLX5E_XDP_XMIT_MODE_XSK:
 *    frame.xsk_meta.
 */
#define MLX5E_XDP_FIFO_ENTRIES2DS_MAX_RATIO 4

union mlx5e_xdp_info {
	enum mlx5e_xdp_xmit_mode mode;
	union {
		struct xdp_frame *xdpf;
		dma_addr_t dma_addr;
	} frame;
	union {
		struct mlx5e_rq *rq;
		u8 num;
		struct page *page;
	} page;
	struct xsk_tx_metadata_compl xsk_meta;
};

struct mlx5e_xsk_param;
int mlx5e_xdp_max_mtu(struct mlx5e_params *params, struct mlx5e_xsk_param *xsk);
bool mlx5e_xdp_handle(struct mlx5e_rq *rq,
		      struct bpf_prog *prog, struct mlx5e_xdp_buff *mlctx);
void mlx5e_xdp_mpwqe_complete(struct mlx5e_xdpsq *sq);
bool mlx5e_poll_xdpsq_cq(struct mlx5e_cq *cq);
void mlx5e_free_xdpsq_descs(struct mlx5e_xdpsq *sq);
void mlx5e_set_xmit_fp(struct mlx5e_xdpsq *sq, bool is_mpw);
void mlx5e_xdp_rx_poll_complete(struct mlx5e_rq *rq);
int mlx5e_xdp_xmit(struct net_device *dev, int n, struct xdp_frame **frames,
		   u32 flags);

extern const struct xdp_metadata_ops mlx5e_xdp_metadata_ops;
extern const struct xsk_tx_metadata_ops mlx5e_xsk_tx_metadata_ops;

INDIRECT_CALLABLE_DECLARE(bool mlx5e_xmit_xdp_frame_mpwqe(struct mlx5e_xdpsq *sq,
							  struct mlx5e_xmit_data *xdptxd,
							  int check_result,
							  struct xsk_tx_metadata *meta));
INDIRECT_CALLABLE_DECLARE(bool mlx5e_xmit_xdp_frame(struct mlx5e_xdpsq *sq,
						    struct mlx5e_xmit_data *xdptxd,
						    int check_result,
						    struct xsk_tx_metadata *meta));
INDIRECT_CALLABLE_DECLARE(int mlx5e_xmit_xdp_frame_check_mpwqe(struct mlx5e_xdpsq *sq));
INDIRECT_CALLABLE_DECLARE(int mlx5e_xmit_xdp_frame_check(struct mlx5e_xdpsq *sq));

static inline void mlx5e_xdp_tx_enable(struct mlx5e_priv *priv)
{
	set_bit(MLX5E_STATE_XDP_TX_ENABLED, &priv->state);

	if (priv->channels.params.xdp_prog)
		set_bit(MLX5E_STATE_XDP_ACTIVE, &priv->state);
}

static inline void mlx5e_xdp_tx_disable(struct mlx5e_priv *priv)
{
	if (priv->channels.params.xdp_prog)
		clear_bit(MLX5E_STATE_XDP_ACTIVE, &priv->state);

	clear_bit(MLX5E_STATE_XDP_TX_ENABLED, &priv->state);
	/* Let other device's napi(s) and XSK wakeups see our new state. */
	synchronize_net();
}

static inline bool mlx5e_xdp_tx_is_enabled(struct mlx5e_priv *priv)
{
	return test_bit(MLX5E_STATE_XDP_TX_ENABLED, &priv->state);
}

static inline bool mlx5e_xdp_is_active(struct mlx5e_priv *priv)
{
	return test_bit(MLX5E_STATE_XDP_ACTIVE, &priv->state);
}

static inline void mlx5e_xmit_xdp_doorbell(struct mlx5e_xdpsq *sq)
{
	if (sq->doorbell_cseg) {
		mlx5e_notify_hw(&sq->wq, sq->pc, sq->uar_map, sq->doorbell_cseg);
		sq->doorbell_cseg = NULL;
	}
}

/* Enable inline WQEs to shift some load from a congested HCA (HW) to
 * a less congested cpu (SW).
 */
static inline bool mlx5e_xdp_get_inline_state(struct mlx5e_xdpsq *sq, bool cur)
{
	u16 outstanding = sq->xdpi_fifo_pc - sq->xdpi_fifo_cc;

#define MLX5E_XDP_INLINE_WATERMARK_LOW	10
#define MLX5E_XDP_INLINE_WATERMARK_HIGH 128

	if (cur && outstanding <= MLX5E_XDP_INLINE_WATERMARK_LOW)
		return false;

	if (!cur && outstanding >= MLX5E_XDP_INLINE_WATERMARK_HIGH)
		return true;

	return cur;
}

static inline bool mlx5e_xdp_mpwqe_is_full(struct mlx5e_tx_mpwqe *session, u8 max_sq_mpw_wqebbs)
{
	if (session->inline_on)
		return session->ds_count + MLX5E_XDP_INLINE_WQE_MAX_DS_CNT >
		       max_sq_mpw_wqebbs * MLX5_SEND_WQEBB_NUM_DS;

	return mlx5e_tx_mpwqe_is_full(session, max_sq_mpw_wqebbs);
}

struct mlx5e_xdp_wqe_info {
	u8 num_wqebbs;
	u8 num_pkts;
};

static inline void
mlx5e_xdp_mpwqe_add_dseg(struct mlx5e_xdpsq *sq,
			 struct mlx5e_xmit_data *xdptxd,
			 struct mlx5e_xdpsq_stats *stats)
{
	struct mlx5e_tx_mpwqe *session = &sq->mpwqe;
	struct mlx5_wqe_data_seg *dseg =
		(struct mlx5_wqe_data_seg *)session->wqe + session->ds_count;
	u32 dma_len = xdptxd->len;

	session->pkt_count++;
	session->bytes_count += dma_len;

	if (session->inline_on && dma_len <= MLX5E_XDP_INLINE_WQE_SZ_THRSD) {
		struct mlx5_wqe_inline_seg *inline_dseg =
			(struct mlx5_wqe_inline_seg *)dseg;
		u16 ds_len = sizeof(*inline_dseg) + dma_len;
		u16 ds_cnt = DIV_ROUND_UP(ds_len, MLX5_SEND_WQE_DS);

		inline_dseg->byte_count = cpu_to_be32(dma_len | MLX5_INLINE_SEG);
		memcpy(inline_dseg->data, xdptxd->data, dma_len);

		session->ds_count += ds_cnt;
		stats->inlnw++;
		return;
	}

	dseg->addr       = cpu_to_be64(xdptxd->dma_addr);
	dseg->byte_count = cpu_to_be32(dma_len);
	dseg->lkey       = sq->mkey_be;
	session->ds_count++;
}

static inline void
mlx5e_xdpi_fifo_push(struct mlx5e_xdp_info_fifo *fifo,
		     union mlx5e_xdp_info xi)
{
	u32 i = (*fifo->pc)++ & fifo->mask;

	fifo->xi[i] = xi;
}

static inline union mlx5e_xdp_info
mlx5e_xdpi_fifo_pop(struct mlx5e_xdp_info_fifo *fifo)
{
	return fifo->xi[(*fifo->cc)++ & fifo->mask];
}
#endif
