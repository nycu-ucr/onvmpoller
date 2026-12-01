/* Native SCTP/IPv4 packet I/O through the existing X-IO/ONVM NF runtime.
 * SCTP state machines remain in the caller's userspace SCTP stack.
 */
#define _GNU_SOURCE
#include "packetio.h"
#include "onvm_nflib.h"
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define XIO_SCTP_MTU 1500U
#define XIO_SCTP_QUEUE 256U
#define XIO_ETH_LEN 14U

struct xio_sctp_packet {
    size_t length;
    unsigned char data[XIO_SCTP_MTU];
};
struct xio_sctp_endpoint {
    uint32_t local[4], peer[4];
    unsigned nlocal, npeer;
    uint16_t port, peer_service;
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    unsigned head, count;
    uint64_t wake;
    struct xio_sctp_packet packets[XIO_SCTP_QUEUE];
};

static struct onvm_nf_local_ctx *runtime_ctx;
static struct rte_mempool *runtime_pool;
static struct xio_sctp_endpoint *active;
static pthread_rwlock_t endpoint_lock = PTHREAD_RWLOCK_INITIALIZER;

void xio_sctp_set_runtime(struct onvm_nf_local_ctx *ctx, struct rte_mempool *pool)
{
    runtime_ctx = ctx;
    runtime_pool = pool;
}
int xio_sctp_runtime_ready(void)
{
    return runtime_ctx != NULL && runtime_ctx->nf != NULL && runtime_pool != NULL;
}
static int contains(const uint32_t *ips, unsigned n, uint32_t value)
{
    for (unsigned i = 0; i < n; ++i) if (ips[i] == value) return 1;
    return 0;
}
static int valid_packet(const struct xio_sctp_endpoint *ep,
                        const unsigned char *p, size_t length, int incoming)
{
    uint32_t src, dst;
    uint16_t sport, dport;
    if (length < 36 || length > XIO_SCTP_MTU || p[0] != 0x45 ||
        p[9] != IPPROTO_SCTP || (((unsigned)p[2] << 8) | p[3]) != length ||
        (p[6] & 0x3f) || p[7]) return 0;
    memcpy(&src, p + 12, 4); memcpy(&dst, p + 16, 4);
    memcpy(&sport, p + 20, 2); memcpy(&dport, p + 22, 2);
    return ntohs(sport) == ep->port && ntohs(dport) == ep->port &&
        contains(incoming ? ep->peer : ep->local,
                 incoming ? ep->npeer : ep->nlocal, src) &&
        contains(incoming ? ep->local : ep->peer,
                 incoming ? ep->nlocal : ep->npeer, dst);
}
int xio_sctp_open(uint16_t peer_service, const uint32_t *local, unsigned nlocal,
                  const uint32_t *peer, unsigned npeer, uint16_t port,
                  struct xio_sctp_endpoint **out)
{
    if (out == NULL) return -EINVAL;
    *out = NULL;
    if (!xio_sctp_runtime_ready()) return -ENODEV;
    if (!peer_service || peer_service >= MAX_SERVICES || !local || !peer ||
        !nlocal || nlocal > 4 || !npeer || npeer > 4 || !port) return -EINVAL;
    struct xio_sctp_endpoint *ep = calloc(1, sizeof(*ep));
    if (!ep) return -ENOMEM;
    ep->peer_service = peer_service; ep->port = port;
    ep->nlocal = nlocal; ep->npeer = npeer;
    memcpy(ep->local, local, nlocal * 4); memcpy(ep->peer, peer, npeer * 4);
    int rc = pthread_mutex_init(&ep->mutex, NULL);
    if (rc) { free(ep); return -rc; }
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (!rc) rc = pthread_cond_init(&ep->changed, &attr);
    pthread_condattr_destroy(&attr);
    if (rc) { pthread_mutex_destroy(&ep->mutex); free(ep); return -rc; }
    pthread_rwlock_wrlock(&endpoint_lock);
    if (active != NULL) {
        pthread_rwlock_unlock(&endpoint_lock);
        pthread_cond_destroy(&ep->changed); pthread_mutex_destroy(&ep->mutex);
        free(ep); return -EBUSY;
    }
    active = ep;
    pthread_rwlock_unlock(&endpoint_lock);
    *out = ep;
    return 0;
}
int xio_sctp_send(struct xio_sctp_endpoint *ep, const void *data, size_t length)
{
    if (!ep || !data || !valid_packet(ep, data, length, 0)) return -EINVAL;
    struct rte_mbuf *packet = rte_pktmbuf_alloc(runtime_pool);
    if (!packet) return -ENOBUFS;
    unsigned char *frame = (unsigned char *)rte_pktmbuf_append(packet,
                                                 XIO_ETH_LEN + length);
    if (!frame) { rte_pktmbuf_free(packet); return -EMSGSIZE; }
    memset(frame, 0, XIO_ETH_LEN);
    frame[12] = 0x08; frame[13] = 0x00;
    memcpy(frame + XIO_ETH_LEN, data, length);
    packet->l2_len = XIO_ETH_LEN; packet->l3_len = 20;
    struct onvm_configuration *config = onvm_nflib_get_onvm_config();
    struct onvm_pkt_meta *meta = onvm_get_pkt_meta(packet, config->dynfield_offset);
    meta->action = ONVM_NF_ACTION_TONF;
    meta->destination = ep->peer_service;
    /* ONVM takes ownership, including freeing the mbuf on TX queue overflow. */
    return onvm_nflib_return_pkt(runtime_ctx->nf, packet);
}

/* -1: use the existing TCP/UDP dispatcher; 0: normal ONVM DROP/free path.
 * The poller copies into a bounded local receive queue before returning, so
 * the SCTP stack never retains an ONVM mbuf or runs on the X-IO poller thread.
 */
int xio_sctp_dispatch(struct rte_mbuf *packet, struct onvm_pkt_meta *meta)
{
    unsigned char header[XIO_ETH_LEN + 36];
    if (!packet || rte_pktmbuf_pkt_len(packet) < sizeof(header)) return -1;
    const unsigned char *p = rte_pktmbuf_read(packet, 0, sizeof(header), header);
    if (!p || p[12] != 0x08 || p[13] != 0 || p[XIO_ETH_LEN + 9] != IPPROTO_SCTP)
        return -1;
    meta->action = ONVM_NF_ACTION_DROP;
    size_t length = rte_pktmbuf_pkt_len(packet) - XIO_ETH_LEN;
    pthread_rwlock_rdlock(&endpoint_lock);
    struct xio_sctp_endpoint *ep = active;
    if (ep && valid_packet(ep, p + XIO_ETH_LEN, length, 1)) {
        pthread_mutex_lock(&ep->mutex);
        if (ep->count < XIO_SCTP_QUEUE) {
            struct xio_sctp_packet *slot = &ep->packets[(ep->head + ep->count) % XIO_SCTP_QUEUE];
            const void *bytes = rte_pktmbuf_read(packet, XIO_ETH_LEN, length, slot->data);
            if (bytes) {
                if (bytes != slot->data) memcpy(slot->data, bytes, length);
                slot->length = length;
                ++ep->count; ++ep->wake;
                pthread_cond_signal(&ep->changed);
            }
        }
        /* A full receive queue drops the packet; native SCTP retransmits. */
        pthread_mutex_unlock(&ep->mutex);
    }
    pthread_rwlock_unlock(&endpoint_lock);
    return 0;
}
int xio_sctp_receive(struct xio_sctp_endpoint *ep, void *data, size_t capacity)
{
    if (!ep || !data) return -EINVAL;
    pthread_mutex_lock(&ep->mutex);
    int rc = -EAGAIN;
    if (ep->count) {
        struct xio_sctp_packet *slot = &ep->packets[ep->head];
        rc = slot->length <= capacity ? (int)slot->length : -EMSGSIZE;
        if (rc > 0) memcpy(data, slot->data, slot->length);
        ep->head = (ep->head + 1) % XIO_SCTP_QUEUE;
        --ep->count;
    }
    pthread_mutex_unlock(&ep->mutex);
    return rc;
}
void xio_sctp_wake(struct xio_sctp_endpoint *ep)
{
    pthread_mutex_lock(&ep->mutex);
    ++ep->wake;
    pthread_cond_broadcast(&ep->changed);
    pthread_mutex_unlock(&ep->mutex);
}
void xio_sctp_wait(struct xio_sctp_endpoint *ep, unsigned us)
{
    struct timespec until;
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_nsec += (long)us * 1000;
    until.tv_sec += until.tv_nsec / 1000000000;
    until.tv_nsec %= 1000000000;
    pthread_mutex_lock(&ep->mutex);
    uint64_t before = ep->wake;
    while (!ep->count && before == ep->wake &&
           pthread_cond_timedwait(&ep->changed, &ep->mutex, &until) == 0) {}
    pthread_mutex_unlock(&ep->mutex);
}
void xio_sctp_close(struct xio_sctp_endpoint *ep)
{
    if (!ep) return;
    /* Caller first stops its own polling/receiving thread. The write lock
     * waits for any in-flight X-IO packet dispatcher to finish copying. */
    pthread_rwlock_wrlock(&endpoint_lock);
    if (active == ep) active = NULL;
    pthread_rwlock_unlock(&endpoint_lock);
    memset(ep->packets, 0, sizeof(ep->packets));
    pthread_cond_destroy(&ep->changed);
    pthread_mutex_destroy(&ep->mutex);
    free(ep);
}
