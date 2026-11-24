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

#include <linux/bpf_trace.h>
#include <net/xdp_sock_drv.h>
#include "en/xdp.h"
#include "en/params.h"
#include <linux/bitfield.h>
#include <net/page_pool/helpers.h>

int mlx5e_xdp_max_mtu(struct mlx5e_params *params,
                      struct mlx5e_xsk_param *xsk) {
  int hr = mlx5e_get_linear_rq_headroom(params, xsk);

  /* Let S := SKB_DATA_ALIGN(sizeof(struct skb_shared_info)).
   * The condition checked in mlx5e_rx_is_linear_skb is:
   *   SKB_DATA_ALIGN(sw_mtu + hard_mtu + hr) + S <= PAGE_SIZE         (1)
   *   (Note that hw_mtu == sw_mtu + hard_mtu.)
   * What is returned from this function is:
   *   max_mtu = PAGE_SIZE - S - hr - hard_mtu                         (2)
   * After assigning sw_mtu := max_mtu, the left side of (1) turns to
   * SKB_DATA_ALIGN(PAGE_SIZE - S) + S, which is equal to PAGE_SIZE,
   * because both PAGE_SIZE and S are already aligned. Any number greater
   * than max_mtu would make the left side of (1) greater than PAGE_SIZE,
   * so max_mtu is the maximum MTU allowed.
   */

  return MLX5E_HW2SW_MTU(params, SKB_MAX_HEAD(hr));
}

static inline bool mlx5e_xmit_xdp_buff(struct mlx5e_xdpsq *sq,
                                       struct mlx5e_rq *rq,
                                       struct xdp_buff *xdp) {
  struct page *page = virt_to_page(xdp->data);
  struct mlx5e_xmit_data_frags xdptxdf = {};
  struct mlx5e_xmit_data *xdptxd;
  struct xdp_frame *xdpf;
  dma_addr_t dma_addr;
  int i;

  xdpf = xdp_convert_buff_to_frame(xdp);
  if (unlikely(!xdpf))
    return false;

  xdptxd = &xdptxdf.xd;
  xdptxd->data = xdpf->data;
  xdptxd->len = xdpf->len;
  xdptxd->has_frags = xdp_frame_has_frags(xdpf);

  if (xdp->rxq->mem.type == MEM_TYPE_XSK_BUFF_POOL) {
    /* The xdp_buff was in the UMEM and was copied into a newly
     * allocated page. The UMEM page was returned via the ZCA, and
     * this new page has to be mapped at this point and has to be
     * unmapped and returned via xdp_return_frame on completion.
     */

    /* Prevent double recycling of the UMEM page. Even in case this
     * function returns false, the xdp_buff shouldn't be recycled,
     * as it was already done in xdp_convert_zc_to_xdp_frame.
     */
    __set_bit(MLX5E_RQ_FLAG_XDP_XMIT, rq->flags); /* non-atomic */

    if (unlikely(xdptxd->has_frags))
      return false;

    dma_addr =
        dma_map_single(sq->pdev, xdptxd->data, xdptxd->len, DMA_TO_DEVICE);
    if (dma_mapping_error(sq->pdev, dma_addr)) {
      xdp_return_frame(xdpf);
      return false;
    }

    xdptxd->dma_addr = dma_addr;

    if (unlikely(!INDIRECT_CALL_2(sq->xmit_xdp_frame,
                                  mlx5e_xmit_xdp_frame_mpwqe,
                                  mlx5e_xmit_xdp_frame, sq, xdptxd, 0, NULL)))
      return false;

    /* xmit_mode == MLX5E_XDP_XMIT_MODE_FRAME */
    mlx5e_xdpi_fifo_push(
        &sq->db.xdpi_fifo,
        (union mlx5e_xdp_info){.mode = MLX5E_XDP_XMIT_MODE_FRAME});
    mlx5e_xdpi_fifo_push(&sq->db.xdpi_fifo,
                         (union mlx5e_xdp_info){.frame.xdpf = xdpf});
    mlx5e_xdpi_fifo_push(&sq->db.xdpi_fifo,
                         (union mlx5e_xdp_info){.frame.dma_addr = dma_addr});
    return true;
  }

  /* Driver assumes that xdp_convert_buff_to_frame returns an xdp_frame
   * that points to the same memory region as the original xdp_buff. It
   * allows to map the memory only once and to use the DMA_BIDIRECTIONAL
   * mode.
   */

  dma_addr = page_pool_get_dma_addr(page) + (xdpf->data - (void *)xdpf);
  dma_sync_single_for_device(sq->pdev, dma_addr, xdptxd->len,
                             DMA_BIDIRECTIONAL);

  if (xdptxd->has_frags) {
    xdptxdf.sinfo = xdp_get_shared_info_from_frame(xdpf);
    xdptxdf.dma_arr = NULL;

    for (i = 0; i < xdptxdf.sinfo->nr_frags; i++) {
      skb_frag_t *frag = &xdptxdf.sinfo->frags[i];
      dma_addr_t addr;
      u32 len;

      addr = page_pool_get_dma_addr(skb_frag_page(frag)) + skb_frag_off(frag);
      len = skb_frag_size(frag);
      dma_sync_single_for_device(sq->pdev, addr, len, DMA_BIDIRECTIONAL);
    }
  }

  xdptxd->dma_addr = dma_addr;
  /* The program's metadata travels with the frame: xdp_convert_buff_to_frame()
   * puts the xdp_frame at data_hard_start and refuses the conversion unless it
   * fits in front of the metadata. Hand the length down so that
   * mlx5e_xdp_read_tx_desc() can look for a stamped A-XDP TX descriptor there.
   */
  xdptxd->meta_len = xdpf->metasize;

  if (unlikely(!INDIRECT_CALL_2(sq->xmit_xdp_frame, mlx5e_xmit_xdp_frame_mpwqe,
                                mlx5e_xmit_xdp_frame, sq, xdptxd, 0, NULL)))
    return false;

  /* xmit_mode == MLX5E_XDP_XMIT_MODE_PAGE */
  mlx5e_xdpi_fifo_push(
      &sq->db.xdpi_fifo,
      (union mlx5e_xdp_info){.mode = MLX5E_XDP_XMIT_MODE_PAGE});

  if (xdptxd->has_frags) {
    mlx5e_xdpi_fifo_push(
        &sq->db.xdpi_fifo,
        (union mlx5e_xdp_info){.page.num = 1 + xdptxdf.sinfo->nr_frags});
    mlx5e_xdpi_fifo_push(&sq->db.xdpi_fifo,
                         (union mlx5e_xdp_info){.page.page = page});
    for (i = 0; i < xdptxdf.sinfo->nr_frags; i++) {
      skb_frag_t *frag = &xdptxdf.sinfo->frags[i];

      mlx5e_xdpi_fifo_push(
          &sq->db.xdpi_fifo,
          (union mlx5e_xdp_info){.page.page = skb_frag_page(frag)});
    }
  } else {
    mlx5e_xdpi_fifo_push(&sq->db.xdpi_fifo,
                         (union mlx5e_xdp_info){.page.num = 1});
    mlx5e_xdpi_fifo_push(&sq->db.xdpi_fifo,
                         (union mlx5e_xdp_info){.page.page = page});
  }

  return true;
}

static int mlx5e_xdp_rx_timestamp(const struct xdp_md *ctx, u64 *timestamp) {
  const struct mlx5e_xdp_buff *_ctx = (void *)ctx;

  if (unlikely(!mlx5e_rx_hw_stamp(_ctx->rq->tstamp)))
    return -ENODATA;

  *timestamp = mlx5e_cqe_ts_to_ns(_ctx->rq->ptp_cyc2time, _ctx->rq->clock,
                                  get_cqe_ts(_ctx->cqe));
  return 0;
}

/* Mapping HW RSS Type bits CQE_RSS_HTYPE_IP + CQE_RSS_HTYPE_L4 into 4-bits*/
#define RSS_TYPE_MAX_TABLE 16 /* 4-bits max 16 entries */
#define RSS_L4 GENMASK(1, 0)
#define RSS_L3 GENMASK(3, 2) /* Same as CQE_RSS_HTYPE_IP */

/* Valid combinations of CQE_RSS_HTYPE_IP + CQE_RSS_HTYPE_L4 sorted numerical */
enum mlx5_rss_hash_type {
  RSS_TYPE_NO_HASH = (FIELD_PREP_CONST(RSS_L3, CQE_RSS_IP_NONE) |
                      FIELD_PREP_CONST(RSS_L4, CQE_RSS_L4_NONE)),
  RSS_TYPE_L3_IPV4 = (FIELD_PREP_CONST(RSS_L3, CQE_RSS_IPV4) |
                      FIELD_PREP_CONST(RSS_L4, CQE_RSS_L4_NONE)),
  RSS_TYPE_L4_IPV4_TCP = (FIELD_PREP_CONST(RSS_L3, CQE_RSS_IPV4) |
                          FIELD_PREP_CONST(RSS_L4, CQE_RSS_L4_TCP)),
  RSS_TYPE_L4_IPV4_UDP = (FIELD_PREP_CONST(RSS_L3, CQE_RSS_IPV4) |
                          FIELD_PREP_CONST(RSS_L4, CQE_RSS_L4_UDP)),
  RSS_TYPE_L4_IPV4_IPSEC = (FIELD_PREP_CONST(RSS_L3, CQE_RSS_IPV4) |
                            FIELD_PREP_CONST(RSS_L4, CQE_RSS_L4_IPSEC)),
  RSS_TYPE_L3_IPV6 = (FIELD_PREP_CONST(RSS_L3, CQE_RSS_IPV6) |
                      FIELD_PREP_CONST(RSS_L4, CQE_RSS_L4_NONE)),
  RSS_TYPE_L4_IPV6_TCP = (FIELD_PREP_CONST(RSS_L3, CQE_RSS_IPV6) |
                          FIELD_PREP_CONST(RSS_L4, CQE_RSS_L4_TCP)),
  RSS_TYPE_L4_IPV6_UDP = (FIELD_PREP_CONST(RSS_L3, CQE_RSS_IPV6) |
                          FIELD_PREP_CONST(RSS_L4, CQE_RSS_L4_UDP)),
  RSS_TYPE_L4_IPV6_IPSEC = (FIELD_PREP_CONST(RSS_L3, CQE_RSS_IPV6) |
                            FIELD_PREP_CONST(RSS_L4, CQE_RSS_L4_IPSEC)),
};

/* Invalid combinations will simply return zero, allows no boundary checks */
static const enum xdp_rss_hash_type mlx5_xdp_rss_type[RSS_TYPE_MAX_TABLE] = {
    [RSS_TYPE_NO_HASH] = XDP_RSS_TYPE_NONE,
    [1] = XDP_RSS_TYPE_NONE, /* Implicit zero */
    [2] = XDP_RSS_TYPE_NONE, /* Implicit zero */
    [3] = XDP_RSS_TYPE_NONE, /* Implicit zero */
    [RSS_TYPE_L3_IPV4] = XDP_RSS_TYPE_L3_IPV4,
    [RSS_TYPE_L4_IPV4_TCP] = XDP_RSS_TYPE_L4_IPV4_TCP,
    [RSS_TYPE_L4_IPV4_UDP] = XDP_RSS_TYPE_L4_IPV4_UDP,
    [RSS_TYPE_L4_IPV4_IPSEC] = XDP_RSS_TYPE_L4_IPV4_IPSEC,
    [RSS_TYPE_L3_IPV6] = XDP_RSS_TYPE_L3_IPV6,
    [RSS_TYPE_L4_IPV6_TCP] = XDP_RSS_TYPE_L4_IPV6_TCP,
    [RSS_TYPE_L4_IPV6_UDP] = XDP_RSS_TYPE_L4_IPV6_UDP,
    [RSS_TYPE_L4_IPV6_IPSEC] = XDP_RSS_TYPE_L4_IPV6_IPSEC,
    [12] = XDP_RSS_TYPE_NONE, /* Implicit zero */
    [13] = XDP_RSS_TYPE_NONE, /* Implicit zero */
    [14] = XDP_RSS_TYPE_NONE, /* Implicit zero */
    [15] = XDP_RSS_TYPE_NONE, /* Implicit zero */
};

static int mlx5e_xdp_rx_hash(const struct xdp_md *ctx, u32 *hash,
                             enum xdp_rss_hash_type *rss_type) {
  const struct mlx5e_xdp_buff *_ctx = (void *)ctx;
  const struct mlx5_cqe64 *cqe = _ctx->cqe;
  u32 hash_type, l4_type, ip_type, lookup;

  if (unlikely(!(_ctx->xdp.rxq->dev->features & NETIF_F_RXHASH)))
    return -ENODATA;

  *hash = be32_to_cpu(cqe->rss_hash_result);

  hash_type = cqe->rss_hash_type;
  BUILD_BUG_ON(CQE_RSS_HTYPE_IP != RSS_L3); /* same mask */
  ip_type = hash_type & CQE_RSS_HTYPE_IP;
  l4_type = FIELD_GET(CQE_RSS_HTYPE_L4, hash_type);
  lookup = ip_type | l4_type;
  *rss_type = mlx5_xdp_rss_type[lookup];

  return 0;
}

static int mlx5e_xdp_rx_vlan_tag(const struct xdp_md *ctx, __be16 *vlan_proto,
                                 u16 *vlan_tci) {
  const struct mlx5e_xdp_buff *_ctx = (void *)ctx;
  const struct mlx5_cqe64 *cqe = _ctx->cqe;

  if (!cqe_has_vlan(cqe))
    return -ENODATA;

  *vlan_proto = htons(ETH_P_8021Q);
  *vlan_tci = be16_to_cpu(cqe->vlan_info);
  return 0;
}

const struct xdp_metadata_ops mlx5e_xdp_metadata_ops = {
    .xmo_rx_timestamp = mlx5e_xdp_rx_timestamp,
    .xmo_rx_hash = mlx5e_xdp_rx_hash,
    .xmo_rx_vlan_tag = mlx5e_xdp_rx_vlan_tag,
};

struct mlx5e_xsk_tx_complete {
  struct mlx5_cqe64 *cqe;
  struct mlx5e_cq *cq;
};

static u64 mlx5e_xsk_fill_timestamp(void *_priv) {
  struct mlx5e_xsk_tx_complete *priv = _priv;
  u64 ts;

  ts = get_cqe_ts(priv->cqe);

  if (mlx5_is_real_time_rq(priv->cq->mdev) ||
      mlx5_is_real_time_sq(priv->cq->mdev))
    return mlx5_real_time_cyc2time(&priv->cq->mdev->clock, ts);

  return mlx5_timecounter_cyc2time(&priv->cq->mdev->clock, ts);
}

static void mlx5e_xsk_request_checksum(u16 csum_start, u16 csum_offset,
                                       void *priv) {
  struct mlx5_wqe_eth_seg *eseg = priv;

  /* HW/FW is doing parsing, so offsets are largely ignored. */
  eseg->cs_flags |= MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM;
}

const struct xsk_tx_metadata_ops mlx5e_xsk_tx_metadata_ops = {
    .tmo_fill_timestamp = mlx5e_xsk_fill_timestamp,
    .tmo_request_checksum = mlx5e_xsk_request_checksum,
};

/* returns true if packet was consumed by xdp */
bool mlx5e_xdp_handle(struct mlx5e_rq *rq, struct bpf_prog *prog,
                      struct mlx5e_xdp_buff *mxbuf) {
  struct xdp_buff *xdp = &mxbuf->xdp;
  u32 act;
  int err;

  act = bpf_prog_run_xdp(prog, xdp);
  switch (act) {
  case XDP_PASS:
    return false;
  case XDP_TX:
    if (unlikely(!mlx5e_xmit_xdp_buff(rq->xdpsq, rq, xdp)))
      goto xdp_abort;
    __set_bit(MLX5E_RQ_FLAG_XDP_XMIT, rq->flags); /* non-atomic */
    return true;
  case XDP_REDIRECT:
    /* When XDP enabled then page-refcnt==1 here */
    err = xdp_do_redirect(rq->netdev, xdp, prog);
    if (unlikely(err))
      goto xdp_abort;
    __set_bit(MLX5E_RQ_FLAG_XDP_XMIT, rq->flags);
    __set_bit(MLX5E_RQ_FLAG_XDP_REDIRECT, rq->flags);
    rq->stats->xdp_redirect++;
    return true;
  default:
    bpf_warn_invalid_xdp_action(rq->netdev, prog, act);
    fallthrough;
  case XDP_ABORTED:
  xdp_abort:
    trace_xdp_exception(rq->netdev, prog, act);
    fallthrough;
  case XDP_DROP:
    rq->stats->xdp_drop++;
    return true;
  }
}

static u16 mlx5e_xdpsq_get_next_pi(struct mlx5e_xdpsq *sq, u16 size) {
  struct mlx5_wq_cyc *wq = &sq->wq;
  u16 pi, contig_wqebbs;

  pi = mlx5_wq_cyc_ctr2ix(wq, sq->pc);
  contig_wqebbs = mlx5_wq_cyc_get_contig_wqebbs(wq, pi);
  if (unlikely(contig_wqebbs < size)) {
    struct mlx5e_xdp_wqe_info *wi, *edge_wi;

    wi = &sq->db.wqe_info[pi];
    edge_wi = wi + contig_wqebbs;

    /* Fill SQ frag edge with NOPs to avoid WQE wrapping two pages. */
    for (; wi < edge_wi; wi++) {
      *wi = (struct mlx5e_xdp_wqe_info){
          .num_wqebbs = 1,
          .num_pkts = 0,
      };
      mlx5e_post_nop(wq, sq->sqn, &sq->pc);
    }
    sq->stats->nops += contig_wqebbs;

    pi = mlx5_wq_cyc_ctr2ix(wq, sq->pc);
  }

  return pi;
}

static void mlx5e_xdp_mpwqe_session_start(struct mlx5e_xdpsq *sq) {
  struct mlx5e_tx_mpwqe *session = &sq->mpwqe;
  struct mlx5e_xdpsq_stats *stats = sq->stats;
  struct mlx5e_tx_wqe *wqe;
  u16 pi;

  pi = mlx5e_xdpsq_get_next_pi(sq, sq->max_sq_mpw_wqebbs);
  wqe = MLX5E_TX_FETCH_WQE(sq, pi);
  net_prefetchw(wqe->data);

  *session = (struct mlx5e_tx_mpwqe){
      .wqe = wqe,
      .bytes_count = 0,
      .ds_count = MLX5E_TX_WQE_EMPTY_DS_COUNT,
      .pkt_count = 0,
      .inline_on = mlx5e_xdp_get_inline_state(sq, session->inline_on),
  };

  stats->mpwqe++;
}

void mlx5e_xdp_mpwqe_complete(struct mlx5e_xdpsq *sq) {
  struct mlx5_wq_cyc *wq = &sq->wq;
  struct mlx5e_tx_mpwqe *session = &sq->mpwqe;
  struct mlx5_wqe_ctrl_seg *cseg = &session->wqe->ctrl;
  u16 ds_count = session->ds_count;
  u16 pi = mlx5_wq_cyc_ctr2ix(wq, sq->pc);
  struct mlx5e_xdp_wqe_info *wi = &sq->db.wqe_info[pi];

  cseg->opmod_idx_opcode =
      cpu_to_be32((sq->pc << 8) | MLX5_OPCODE_ENHANCED_MPSW);
  cseg->qpn_ds = cpu_to_be32((sq->sqn << 8) | ds_count);

  wi->num_wqebbs = DIV_ROUND_UP(ds_count, MLX5_SEND_WQEBB_NUM_DS);
  wi->num_pkts = session->pkt_count;

  sq->pc += wi->num_wqebbs;

  sq->doorbell_cseg = cseg;

  session->wqe = NULL; /* Close session */
}

enum {
  MLX5E_XDP_CHECK_OK = 1,
  MLX5E_XDP_CHECK_START_MPWQE = 2,
};

INDIRECT_CALLABLE_SCOPE int
mlx5e_xmit_xdp_frame_check_mpwqe(struct mlx5e_xdpsq *sq) {
  if (unlikely(!sq->mpwqe.wqe)) {
    if (unlikely(
            !mlx5e_wqc_has_room_for(&sq->wq, sq->cc, sq->pc, sq->stop_room))) {
      /* SQ is full, ring doorbell */
      mlx5e_xmit_xdp_doorbell(sq);
      sq->stats->full++;
      return -EBUSY;
    }

    return MLX5E_XDP_CHECK_START_MPWQE;
  }

  return MLX5E_XDP_CHECK_OK;
}

INDIRECT_CALLABLE_SCOPE bool
mlx5e_xmit_xdp_frame(struct mlx5e_xdpsq *sq, struct mlx5e_xmit_data *xdptxd,
                     int check_result, struct xsk_tx_metadata *meta);

INDIRECT_CALLABLE_SCOPE bool
mlx5e_xmit_xdp_frame_mpwqe(struct mlx5e_xdpsq *sq,
                           struct mlx5e_xmit_data *xdptxd, int check_result,
                           struct xsk_tx_metadata *meta) {
  struct mlx5e_tx_mpwqe *session = &sq->mpwqe;
  struct mlx5e_xdpsq_stats *stats = sq->stats;
  struct mlx5e_xmit_data *p = xdptxd;
  struct mlx5e_xmit_data tmp;

  if (xdptxd->has_frags) {
    struct mlx5e_xmit_data_frags *xdptxdf =
        container_of(xdptxd, struct mlx5e_xmit_data_frags, xd);

    if (!!xdptxd->len + xdptxdf->sinfo->nr_frags > 1) {
      /* MPWQE is enabled, but a multi-buffer packet is queued for
       * transmission. MPWQE can't send fragmented packets, so close
       * the current session and fall back to a regular WQE.
       */
      if (unlikely(sq->mpwqe.wqe))
        mlx5e_xdp_mpwqe_complete(sq);
      return mlx5e_xmit_xdp_frame(sq, xdptxd, 0, meta);
    }
    if (!xdptxd->len) {
      skb_frag_t *frag = &xdptxdf->sinfo->frags[0];

      tmp.data = skb_frag_address(frag);
      tmp.len = skb_frag_size(frag);
      tmp.dma_addr = xdptxdf->dma_arr
                         ? xdptxdf->dma_arr[0]
                         : page_pool_get_dma_addr(skb_frag_page(frag)) +
                               skb_frag_off(frag);
      /* No metadata in front of a fragment. Set explicitly: @tmp is not
       * zero-initialised, and an uninitialised meta_len would be read as a
       * descriptor length.
       */
      tmp.meta_len = 0;
      p = &tmp;
    }
  }

  /* A stamped A-XDP TX descriptor (en/xdp.h) can only reach the NIC through
   * the regular-WQE path: an MPWQE session shares one eseg between many
   * packets, so there is no per-packet inline header or flow tag to give. Say
   * so once instead of dropping the request on the floor -- MPWQE is turned
   * off with `ethtool --set-priv-flags <dev> xdp_tx_mpwqe off`.
   */
  if (unlikely(xdptxd->meta_len >= AXDP_TX_DESC_LEN &&
               ((const u32 *)((const char *)xdptxd->data -
                              xdptxd->meta_len))[2] == AXDP_TX_MAGIC))
    pr_warn_ratelimited(
        "mlx5e: XDP TX descriptor ignored, xdp_tx_mpwqe is on\n");

  if (unlikely(p->len > sq->hw_mtu)) {
    stats->err++;
    return false;
  }

  if (!check_result)
    check_result = mlx5e_xmit_xdp_frame_check_mpwqe(sq);
  if (unlikely(check_result < 0))
    return false;

  if (check_result == MLX5E_XDP_CHECK_START_MPWQE) {
    /* Start the session when nothing can fail, so it's guaranteed
     * that if there is an active session, it has at least one dseg,
     * and it's safe to complete it at any time.
     */
    mlx5e_xdp_mpwqe_session_start(sq);
    xsk_tx_metadata_request(meta, &mlx5e_xsk_tx_metadata_ops,
                            &session->wqe->eth);
  }

  mlx5e_xdp_mpwqe_add_dseg(sq, p, stats);

  if (unlikely(mlx5e_xdp_mpwqe_is_full(session, sq->max_sq_mpw_wqebbs)))
    mlx5e_xdp_mpwqe_complete(sq);

  stats->xmit++;
  return true;
}

static int mlx5e_xmit_xdp_frame_check_stop_room(struct mlx5e_xdpsq *sq,
                                                int stop_room) {
  if (unlikely(!mlx5e_wqc_has_room_for(&sq->wq, sq->cc, sq->pc, stop_room))) {
    /* SQ is full, ring doorbell */
    mlx5e_xmit_xdp_doorbell(sq);
    sq->stats->full++;
    return -EBUSY;
  }

  return MLX5E_XDP_CHECK_OK;
}

INDIRECT_CALLABLE_SCOPE int mlx5e_xmit_xdp_frame_check(struct mlx5e_xdpsq *sq) {
  return mlx5e_xmit_xdp_frame_check_stop_room(sq, 1);
}

/* Same situation as the regular TX path (MLX5_UNSAFE_MEMCPY_DISCLAIMER in
 * en_tx.c): a WQE inline header longer than two bytes deliberately runs past
 * the eseg->inline_hdr.start flex member into the WQE segments that follow,
 * which CONFIG_FORTIFY_SOURCE reports as a field-spanning write.
 *
 * The size is bounds-checked in mlx5e_xdp_read_tx_desc() below, and that check
 * is the only thing standing between a BPF program and the WQ ring. Do not
 * weaken it.
 */
#define MLX5E_XDP_UNSAFE_MEMCPY_DISCLAIMER                                     \
  "Bounds-checked in mlx5e_xdp_read_tx_desc(); intentionally crosses the "     \
  "eseg->inline_hdr.start flex array boundary."

/* Read the A-XDP TX descriptor a program stamped into its metadata area
 * (layout in en/xdp.h) and hand back a pair that is always safe to use.
 * {0, 0} means "no descriptor", which is exactly the pre-A-XDP behaviour: the
 * driver's own inlining and no TX flow tag.
 *
 * Never trust the length: it lives in a page the BPF program can write, so
 * handing it straight to memcpy() is kernel memory corruption. Only
 * xdptxd->meta_len bytes in front of the packet are known to be ours, and only
 * the XDP_TX paths set that at all -- see the field in en/txrx.h.
 */
static void mlx5e_xdp_read_tx_desc(struct mlx5e_xdpsq *sq,
                                   struct mlx5e_xmit_data *xdptxd, u32 *tag,
                                   u16 *inline_hdr_size, bool *replace,
                                   bool *gather) {
  u32 *desc, size, room, max;
  bool want_gather;

  *tag = 0;
  *inline_hdr_size = 0;
  *replace = false;
  *gather = false;

  if (xdptxd->meta_len < AXDP_TX_DESC_LEN)
    return;

  desc = (u32 *)((char *)xdptxd->data - xdptxd->meta_len);
  if (desc[2] != AXDP_TX_MAGIC)
    return;

  /* Consume the magic, so that a recycled page cannot replay this descriptor
   * for a later packet whose program widened data_meta but stamped nothing.
   */
  desc[2] = 0;

  room = xdptxd->meta_len - (u32)AXDP_TX_DESC_LEN;
  size = desc[1] & AXDP_TX_SIZE_MASK;
  want_gather = size && (desc[1] & AXDP_TX_GATHER);

  /* A gather header goes into a slot of the SQ's header ring, so it is
   * bounded by the slot, not by what fits in a WQE. An SQ without a ring
   * (en_main.c only builds one for c->rq_xdpsq) cannot honour the request,
   * and inlining instead would quietly hand back a different frame layout
   * cost than the one asked for: refuse it like any other bad descriptor.
   */
  if (want_gather && unlikely(!sq->hdr_chunks)) {
    pr_warn_ratelimited("mlx5e: XDP gather header on an SQ with no header "
                        "ring\n");
    sq->stats->err++;
    return;
  }
  max = want_gather ? MLX5E_XDP_MAX_GATHER : MLX5E_XDP_MAX_INLINE;
  /* Bounded by the hard cap and by the meta bytes actually present. Not by
   * xdptxd->len: the NIC *prepends* the inline header to the DMA'd bytes, so
   * the packet length says nothing about how long the header may be -- a
   * program that shortens the packet with bpf_xdp_adjust_head() to replace its
   * head legitimately has len < inline_hdr_size. The resulting frame size is
   * checked against sq->hw_mtu by the caller.
   */
  if (size > max || size > room) {
    pr_warn_ratelimited("mlx5e: rejecting XDP %s header of %u bytes (max "
                        "%u, meta room %u)\n",
                        want_gather ? "gather" : "inline", size, max, room);
    sq->stats->err++;
    return;
  }

  /* The min-inline path strips MLX5E_XDP_MIN_INLINE bytes off the DMA and
   * inlines them itself; a program-supplied header would silently replace them
   * with unrelated bytes. Refuse rather than corrupt the packet. A gather
   * header is no better off: the NIC would put the inlined bytes of the
   * *packet* on the wire ahead of it.
   */
  if (size && sq->min_inline_mode != MLX5_INLINE_MODE_NONE) {
    pr_warn_ratelimited(
        "mlx5e: XDP inline header needs min_inline_mode NONE (is %d)\n",
        sq->min_inline_mode);
    sq->stats->err++;
    return;
  }

  *tag = desc[0];
  *inline_hdr_size = (u16)size;
  *replace = size && (desc[1] & AXDP_TX_REPLACE);
  *gather = want_gather;
}

INDIRECT_CALLABLE_SCOPE bool
mlx5e_xmit_xdp_frame(struct mlx5e_xdpsq *sq, struct mlx5e_xmit_data *xdptxd,
                     int check_result, struct xsk_tx_metadata *meta) {
  struct mlx5e_xmit_data_frags *xdptxdf =
      container_of(xdptxd, struct mlx5e_xmit_data_frags, xd);
  struct mlx5_wq_cyc *wq = &sq->wq;
  struct mlx5_wqe_ctrl_seg *cseg;
  struct mlx5_wqe_data_seg *dseg;
  struct mlx5_wqe_eth_seg *eseg;
  struct mlx5e_tx_wqe *wqe;

  dma_addr_t dma_addr = xdptxd->dma_addr;
  u32 dma_len = xdptxd->len;
  u16 ds_cnt, inline_hdr_sz;
  unsigned int frags_size;
  u8 num_wqebbs = 1;
  int num_frags = 0;
  bool inline_ok;
  bool linear;
  u16 pi;

  /* The TX offload the program asked for, or {NULL, 0, 0}. */
  const u8 *axdp_hdr;
  u16 axdp_hdr_sz;
  u32 axdp_tag;
  /* Total bytes inlined into the WQE, and the DS they take up beyond the two
   * that fit in the eseg itself. inline_hdr_sz (taken off the front of the
   * packet, the driver's doing) and axdp_hdr_sz (prepended to the packet, the
   * program's doing) are mutually exclusive: mlx5e_xdp_read_tx_desc() refuses
   * a program header unless min_inline_mode is NONE.
   */
  u16 total_inline, inline_ds;
  bool axdp_replace;
  /* With AXDP_TX_GATHER the program's header is not inlined at all: it goes
   * to the header ring and gets a data segment of its own. axdp_hdr_sz is
   * still the header's length either way (it is on the wire either way);
   * axdp_inline_sz is the part of it that lands in the WQE.
   */
  bool axdp_gather;
  u16 axdp_inline_sz;

  struct mlx5e_xdpsq_stats *stats = sq->stats;

  mlx5e_xdp_read_tx_desc(sq, xdptxd, &axdp_tag, &axdp_hdr_sz, &axdp_replace,
                         &axdp_gather);
  axdp_hdr = axdp_hdr_sz
                 ? (const u8 *)xdptxd->data - xdptxd->meta_len + AXDP_TX_DESC_LEN
                 : NULL;
  axdp_inline_sz = axdp_gather ? 0 : axdp_hdr_sz;

  if (axdp_replace) {
    /* The header stands in for the packet's first axdp_hdr_sz bytes: leave
     * them out of the DMA and the frame keeps its length. Done here rather
     * than by the program so that it works where the program may not touch
     * the packet -- see AXDP_TX_REPLACE in en/xdp.h.
     */
    if (unlikely(dma_len < axdp_hdr_sz)) {
      stats->err++;
      return false;
    }
    dma_addr += axdp_hdr_sz;
    dma_len -= axdp_hdr_sz;
  }

  inline_ok = sq->min_inline_mode == MLX5_INLINE_MODE_NONE ||
              dma_len >= MLX5E_XDP_MIN_INLINE;
  frags_size = xdptxd->has_frags ? xdptxdf->sinfo->xdp_frags_size : 0;

  /* axdp_hdr_sz counts towards the frame the NIC puts on the wire. */
  if (unlikely(!inline_ok ||
               sq->hw_mtu < dma_len + frags_size + axdp_hdr_sz)) {
    stats->err++;
    return false;
  }

  inline_hdr_sz = 0;
  if (sq->min_inline_mode != MLX5_INLINE_MODE_NONE)
    inline_hdr_sz = MLX5E_XDP_MIN_INLINE;

  linear = !!(dma_len - inline_hdr_sz);
  total_inline = inline_hdr_sz + axdp_inline_sz;
  /* For the driver's own 18-byte min-inline header this comes out as 1, i.e.
   * the !!inline_hdr_sz it replaces.
   */
  inline_ds = total_inline > sizeof(eseg->inline_hdr.start)
                  ? DIV_ROUND_UP(total_inline - sizeof(eseg->inline_hdr.start),
                                 MLX5_SEND_WQE_DS)
                  : 0;
  /* + one dseg for a gather header, in front of the packet's own. */
  ds_cnt = MLX5E_TX_WQE_EMPTY_DS_COUNT + inline_ds + axdp_gather + linear;

  if (xdptxd->has_frags) {
    ds_cnt += xdptxdf->sinfo->nr_frags;
    num_frags = xdptxdf->sinfo->nr_frags;
  }
  /* Derive num_wqebbs from ds_cnt rather than computing it separately, so the
   * two cannot disagree. It matters now that ds_cnt is no longer bounded by a
   * single WQEBB on the linear path: a 64-byte program header takes seven DS,
   * and reserving room for one WQEBB would let the ring wrap onto itself.
   *
   * Assuming MLX5_CAP_GEN(mdev, max_wqe_sz_sq) is big enough to hold all
   * fragments.
   */
  num_wqebbs = DIV_ROUND_UP(ds_cnt, MLX5_SEND_WQEBB_NUM_DS);
  if (unlikely(num_wqebbs > MLX5_SEND_WQE_MAX_WQEBBS)) {
    stats->err++;
    return false;
  }

  /* check_result must be 0 if sinfo is passed -- and so it is if a program
   * header is: only mlx5e_xmit_xdp_buff() fills in meta_len, and it always
   * passes 0, so the stop room below is always computed with num_wqebbs in
   * hand.
   */
  if (!check_result)
    check_result =
        mlx5e_xmit_xdp_frame_check_stop_room(sq, MLX5E_STOP_ROOM(num_wqebbs));
  if (unlikely(check_result < 0))
    return false;

  pi = mlx5e_xdpsq_get_next_pi(sq, num_wqebbs);
  wqe = mlx5_wq_cyc_get_wqe(wq, pi);
  net_prefetchw(wqe);

  cseg = &wqe->ctrl;
  eseg = &wqe->eth;
  dseg = wqe->data;

  /* copy the inline part if required */
  if (inline_hdr_sz) {
    memcpy(eseg->inline_hdr.start, xdptxd->data,
           sizeof(eseg->inline_hdr.start));
    memcpy(dseg, xdptxd->data + sizeof(eseg->inline_hdr.start),
           inline_hdr_sz - sizeof(eseg->inline_hdr.start));
    dma_len -= inline_hdr_sz;
    dma_addr += inline_hdr_sz;
    dseg++;
  } else if (axdp_gather) {
    /* The program's header, by reference. Copied into the slot that belongs
     * to this WQE (it starts at ring index pi, and nothing else uses that slot
     * until this WQE has completed and the ring has come round), and made
     * visible to the device before the doorbell. The copy is not optional:
     * on the shared-page clone path the metadata it comes from is overwritten
     * by the program's next run, long before the NIC reads this dseg.
     */
    struct mlx5e_xdp_hdr_chunk *chunk =
        &sq->hdr_chunks[pi / MLX5E_XDP_GATHER_SLOTS_PER_PAGE];
    u32 off = (pi % MLX5E_XDP_GATHER_SLOTS_PER_PAGE) * MLX5E_XDP_GATHER_SLOT_SZ;
    dma_addr_t slot_dma = chunk->dma + off;

    memcpy((u8 *)chunk->va + off, axdp_hdr, axdp_hdr_sz);
    dma_sync_single_for_device(sq->pdev, slot_dma, axdp_hdr_sz, DMA_TO_DEVICE);

    dseg->addr = cpu_to_be64(slot_dma);
    dseg->byte_count = cpu_to_be32(axdp_hdr_sz);
    dseg->lkey = sq->mkey_be;
    dseg++;
  } else if (axdp_hdr_sz) {
    /* The program's header. Nothing comes off the DMA for it -- the NIC
     * prepends it to the packet, which is the whole point: no byte of the
     * packet is copied or moved to make room. It runs past
     * eseg->inline_hdr.start into the inline_ds segments accounted for above,
     * hence unsafe_memcpy().
     */
    unsafe_memcpy(eseg->inline_hdr.start, axdp_hdr, axdp_hdr_sz,
                  MLX5E_XDP_UNSAFE_MEMCPY_DISCLAIMER);
    dseg += inline_ds;
  }

  /* write the dma part */
  if (linear) {
    dseg->addr = cpu_to_be64(dma_addr);
    dseg->byte_count = cpu_to_be32(dma_len);
    dseg->lkey = sq->mkey_be;
    dseg++;
  }

  cseg->opmod_idx_opcode = cpu_to_be32((sq->pc << 8) | MLX5_OPCODE_SEND);

  if (test_bit(MLX5E_SQ_STATE_XDP_MULTIBUF, &sq->state)) {
    int i;

    memset(&cseg->trailer, 0, sizeof(cseg->trailer));
    /* Stops short of the inline_hdr union, so any header copied above
     * survives -- but it does clear flow_table_metadata, hence the order.
     */
    memset(eseg, 0, sizeof(*eseg) - sizeof(eseg->trailer));

    eseg->flow_table_metadata = (__force __be32)axdp_tag;
    eseg->inline_hdr.sz = cpu_to_be16(total_inline);

    for (i = 0; i < num_frags; i++) {
      skb_frag_t *frag = &xdptxdf->sinfo->frags[i];
      dma_addr_t addr;

      addr = xdptxdf->dma_arr ? xdptxdf->dma_arr[i]
                              : page_pool_get_dma_addr(skb_frag_page(frag)) +
                                    skb_frag_off(frag);

      dseg->addr = cpu_to_be64(addr);
      dseg->byte_count = cpu_to_be32(skb_frag_size(frag));
      dseg->lkey = sq->mkey_be;
      dseg++;
    }

    cseg->qpn_ds = cpu_to_be32((sq->sqn << 8) | ds_cnt);

    sq->db.wqe_info[pi] = (struct mlx5e_xdp_wqe_info){
        .num_wqebbs = num_wqebbs,
        .num_pkts = 1,
    };

    sq->pc += num_wqebbs;
  } else {
    /* The fixed fields of this WQE were pre-initialised once at SQ open time
     * (mlx5e_open_xdpsq()), which holds only as long as every packet through
     * the SQ has the same geometry. A program-supplied inline header changes
     * ds_cnt, inline_hdr.sz and flow_table_metadata for this slot, and slots
     * come back around, so write all of them on every packet: left to the
     * prefill, the next packet to land here would inherit the previous one's
     * header length and tag.
     *
     * The prefill also left every field this branch does not write as zero,
     * and without an inline header nothing ever disturbed them: a WQE was one
     * WQEBB, so it wrote only inside its own slot. An inline header of more
     * than 34 bytes makes the WQE two WQEBBs, and its data segment then lands
     * exactly on top of the next slot's cseg and eseg -- so once the ring has
     * come round, that slot's swp_* offsets, cs_flags, swp_flags and mss read
     * back as the low bytes of a DMA address instead of zero, and the NIC
     * faults the WQE (requester error) rather than sending it. Zero them here
     * the way the multibuf branch above always has; that branch is immune for
     * the same reason, having always had multi-WQEBB WQEs to cope with.
     */
    memset(&cseg->trailer, 0, sizeof(cseg->trailer));
    memset(eseg, 0, sizeof(*eseg) - sizeof(eseg->trailer));

    cseg->qpn_ds = cpu_to_be32((sq->sqn << 8) | ds_cnt);
    eseg->flow_table_metadata = (__force __be32)axdp_tag;
    eseg->inline_hdr.sz = cpu_to_be16(total_inline);
    sq->db.wqe_info[pi] = (struct mlx5e_xdp_wqe_info){
        .num_wqebbs = num_wqebbs,
        .num_pkts = 1,
    };

    sq->pc += num_wqebbs;
  }

  xsk_tx_metadata_request(meta, &mlx5e_xsk_tx_metadata_ops, eseg);

  sq->doorbell_cseg = cseg;

  stats->xmit++;
  return true;
}

static void mlx5e_free_xdpsq_desc(struct mlx5e_xdpsq *sq,
                                  struct mlx5e_xdp_wqe_info *wi,
                                  u32 *xsk_frames, struct xdp_frame_bulk *bq,
                                  struct mlx5e_cq *cq, struct mlx5_cqe64 *cqe) {
  struct mlx5e_xdp_info_fifo *xdpi_fifo = &sq->db.xdpi_fifo;
  u16 i;

  for (i = 0; i < wi->num_pkts; i++) {
    union mlx5e_xdp_info xdpi = mlx5e_xdpi_fifo_pop(xdpi_fifo);

    switch (xdpi.mode) {
    case MLX5E_XDP_XMIT_MODE_FRAME: {
      /* XDP_TX from the XSK RQ and XDP_REDIRECT */
      struct xdp_frame *xdpf;
      dma_addr_t dma_addr;

      xdpi = mlx5e_xdpi_fifo_pop(xdpi_fifo);
      xdpf = xdpi.frame.xdpf;
      xdpi = mlx5e_xdpi_fifo_pop(xdpi_fifo);
      dma_addr = xdpi.frame.dma_addr;

      dma_unmap_single(sq->pdev, dma_addr, xdpf->len, DMA_TO_DEVICE);
      if (xdp_frame_has_frags(xdpf)) {
        struct skb_shared_info *sinfo;
        int j;

        sinfo = xdp_get_shared_info_from_frame(xdpf);
        for (j = 0; j < sinfo->nr_frags; j++) {
          skb_frag_t *frag = &sinfo->frags[j];

          xdpi = mlx5e_xdpi_fifo_pop(xdpi_fifo);
          dma_addr = xdpi.frame.dma_addr;

          dma_unmap_single(sq->pdev, dma_addr, skb_frag_size(frag),
                           DMA_TO_DEVICE);
        }
      }
      xdp_return_frame_bulk(xdpf, bq);
      break;
    }
    case MLX5E_XDP_XMIT_MODE_PAGE: {
      /* XDP_TX from the regular RQ */
      u8 num, n = 0;

      xdpi = mlx5e_xdpi_fifo_pop(xdpi_fifo);
      num = xdpi.page.num;

      do {
        struct page *page;

        xdpi = mlx5e_xdpi_fifo_pop(xdpi_fifo);
        page = xdpi.page.page;

        /* No need to check ((page->pp_magic & ~0x3UL) == PP_SIGNATURE)
         * as we know this is a page_pool page.
         */
        page_pool_recycle_direct(page->pp, page);
      } while (++n < num);

      break;
    }
    case MLX5E_XDP_XMIT_MODE_XSK: {
      /* AF_XDP send */
      struct xsk_tx_metadata_compl *compl = NULL;
      struct mlx5e_xsk_tx_complete priv = {
          .cqe = cqe,
          .cq = cq,
      };

      if (xp_tx_metadata_enabled(sq->xsk_pool)) {
        xdpi = mlx5e_xdpi_fifo_pop(xdpi_fifo);
        compl = &xdpi.xsk_meta;

        xsk_tx_metadata_complete(compl, &mlx5e_xsk_tx_metadata_ops, &priv);
      }

      (*xsk_frames)++;
      break;
    }
    default:
      WARN_ON_ONCE(true);
    }
  }
}

bool mlx5e_poll_xdpsq_cq(struct mlx5e_cq *cq) {
  struct xdp_frame_bulk bq;
  struct mlx5e_xdpsq *sq;
  struct mlx5_cqe64 *cqe;
  u32 xsk_frames = 0;
  u16 sqcc;
  int i;

  xdp_frame_bulk_init(&bq);

  sq = container_of(cq, struct mlx5e_xdpsq, cq);

  if (unlikely(!test_bit(MLX5E_SQ_STATE_ENABLED, &sq->state)))
    return false;

  cqe = mlx5_cqwq_get_cqe(&cq->wq);
  if (!cqe)
    return false;

  /* sq->cc must be updated only after mlx5_cqwq_update_db_record(),
   * otherwise a cq overrun may occur
   */
  sqcc = sq->cc;

  i = 0;
  do {
    struct mlx5e_xdp_wqe_info *wi;
    u16 wqe_counter, ci;
    bool last_wqe;

    mlx5_cqwq_pop(&cq->wq);

    wqe_counter = be16_to_cpu(cqe->wqe_counter);

    do {
      last_wqe = (sqcc == wqe_counter);
      ci = mlx5_wq_cyc_ctr2ix(&sq->wq, sqcc);
      wi = &sq->db.wqe_info[ci];

      sqcc += wi->num_wqebbs;

      mlx5e_free_xdpsq_desc(sq, wi, &xsk_frames, &bq, cq, cqe);
    } while (!last_wqe);

    if (unlikely(get_cqe_opcode(cqe) != MLX5_CQE_REQ)) {
      netdev_WARN_ONCE(sq->channel->netdev, "Bad OP in XDPSQ CQE: 0x%x\n",
                       get_cqe_opcode(cqe));
      mlx5e_dump_error_cqe(&sq->cq, sq->sqn, (struct mlx5_err_cqe *)cqe);
      mlx5_wq_cyc_wqe_dump(&sq->wq, ci, wi->num_wqebbs);
    }
  } while ((++i < MLX5E_TX_CQ_POLL_BUDGET) &&
           (cqe = mlx5_cqwq_get_cqe(&cq->wq)));

  xdp_flush_frame_bulk(&bq);

  if (xsk_frames)
    xsk_tx_completed(sq->xsk_pool, xsk_frames);

  sq->stats->cqes += i;

  mlx5_cqwq_update_db_record(&cq->wq);

  /* ensure cq space is freed before enabling more cqes */
  wmb();

  sq->cc = sqcc;
  return (i == MLX5E_TX_CQ_POLL_BUDGET);
}

void mlx5e_free_xdpsq_descs(struct mlx5e_xdpsq *sq) {
  struct xdp_frame_bulk bq;
  u32 xsk_frames = 0;

  xdp_frame_bulk_init(&bq);

  rcu_read_lock(); /* need for xdp_return_frame_bulk */

  while (sq->cc != sq->pc) {
    struct mlx5e_xdp_wqe_info *wi;
    u16 ci;

    ci = mlx5_wq_cyc_ctr2ix(&sq->wq, sq->cc);
    wi = &sq->db.wqe_info[ci];

    sq->cc += wi->num_wqebbs;

    mlx5e_free_xdpsq_desc(sq, wi, &xsk_frames, &bq, NULL, NULL);
  }

  xdp_flush_frame_bulk(&bq);
  rcu_read_unlock();

  if (xsk_frames)
    xsk_tx_completed(sq->xsk_pool, xsk_frames);
}

int mlx5e_xdp_xmit(struct net_device *dev, int n, struct xdp_frame **frames,
                   u32 flags) {
  struct mlx5e_priv *priv = netdev_priv(dev);
  struct mlx5e_xdpsq *sq;
  int nxmit = 0;
  int sq_num;
  int i;

  /* this flag is sufficient, no need to test internal sq state */
  if (unlikely(!mlx5e_xdp_tx_is_enabled(priv)))
    return -ENETDOWN;

  if (unlikely(flags & ~XDP_XMIT_FLAGS_MASK))
    return -EINVAL;

  sq_num = smp_processor_id();

  if (unlikely(sq_num >= priv->channels.num))
    return -ENXIO;

  sq = &priv->channels.c[sq_num]->xdpsq;

  for (i = 0; i < n; i++) {
    struct mlx5e_xmit_data_frags xdptxdf = {};
    struct xdp_frame *xdpf = frames[i];
    dma_addr_t dma_arr[MAX_SKB_FRAGS];
    struct mlx5e_xmit_data *xdptxd;
    bool ret;

    xdptxd = &xdptxdf.xd;
    xdptxd->data = xdpf->data;
    xdptxd->len = xdpf->len;
    xdptxd->has_frags = xdp_frame_has_frags(xdpf);
    xdptxd->dma_addr =
        dma_map_single(sq->pdev, xdptxd->data, xdptxd->len, DMA_TO_DEVICE);

    if (unlikely(dma_mapping_error(sq->pdev, xdptxd->dma_addr)))
      break;

    if (xdptxd->has_frags) {
      int j;

      xdptxdf.sinfo = xdp_get_shared_info_from_frame(xdpf);
      xdptxdf.dma_arr = dma_arr;
      for (j = 0; j < xdptxdf.sinfo->nr_frags; j++) {
        skb_frag_t *frag = &xdptxdf.sinfo->frags[j];

        dma_arr[j] = dma_map_single(sq->pdev, skb_frag_address(frag),
                                    skb_frag_size(frag), DMA_TO_DEVICE);

        if (!dma_mapping_error(sq->pdev, dma_arr[j]))
          continue;
        /* mapping error */
        while (--j >= 0)
          dma_unmap_single(sq->pdev, dma_arr[j],
                           skb_frag_size(&xdptxdf.sinfo->frags[j]),
                           DMA_TO_DEVICE);
        goto out;
      }
    }

    ret = INDIRECT_CALL_2(sq->xmit_xdp_frame, mlx5e_xmit_xdp_frame_mpwqe,
                          mlx5e_xmit_xdp_frame, sq, xdptxd, 0, NULL);
    if (unlikely(!ret)) {
      int j;

      dma_unmap_single(sq->pdev, xdptxd->dma_addr, xdptxd->len, DMA_TO_DEVICE);
      if (!xdptxd->has_frags)
        break;
      for (j = 0; j < xdptxdf.sinfo->nr_frags; j++)
        dma_unmap_single(sq->pdev, dma_arr[j],
                         skb_frag_size(&xdptxdf.sinfo->frags[j]),
                         DMA_TO_DEVICE);
      break;
    }

    /* xmit_mode == MLX5E_XDP_XMIT_MODE_FRAME */
    mlx5e_xdpi_fifo_push(
        &sq->db.xdpi_fifo,
        (union mlx5e_xdp_info){.mode = MLX5E_XDP_XMIT_MODE_FRAME});
    mlx5e_xdpi_fifo_push(&sq->db.xdpi_fifo,
                         (union mlx5e_xdp_info){.frame.xdpf = xdpf});
    mlx5e_xdpi_fifo_push(
        &sq->db.xdpi_fifo,
        (union mlx5e_xdp_info){.frame.dma_addr = xdptxd->dma_addr});
    if (xdptxd->has_frags) {
      int j;

      for (j = 0; j < xdptxdf.sinfo->nr_frags; j++)
        mlx5e_xdpi_fifo_push(
            &sq->db.xdpi_fifo,
            (union mlx5e_xdp_info){.frame.dma_addr = dma_arr[j]});
    }
    nxmit++;
  }

out:
  if (sq->mpwqe.wqe)
    mlx5e_xdp_mpwqe_complete(sq);

  if (flags & XDP_XMIT_FLUSH)
    mlx5e_xmit_xdp_doorbell(sq);

  return nxmit;
}

void mlx5e_xdp_rx_poll_complete(struct mlx5e_rq *rq) {
  struct mlx5e_xdpsq *xdpsq = rq->xdpsq;

  if (xdpsq->mpwqe.wqe)
    mlx5e_xdp_mpwqe_complete(xdpsq);

  mlx5e_xmit_xdp_doorbell(xdpsq);

  if (test_bit(MLX5E_RQ_FLAG_XDP_REDIRECT, rq->flags)) {
    xdp_do_flush();
    __clear_bit(MLX5E_RQ_FLAG_XDP_REDIRECT, rq->flags);
  }
}

void mlx5e_set_xmit_fp(struct mlx5e_xdpsq *sq, bool is_mpw) {
  sq->xmit_xdp_frame_check =
      is_mpw ? mlx5e_xmit_xdp_frame_check_mpwqe : mlx5e_xmit_xdp_frame_check;
  sq->xmit_xdp_frame =
      is_mpw ? mlx5e_xmit_xdp_frame_mpwqe : mlx5e_xmit_xdp_frame;
}
