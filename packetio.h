#ifndef XIO_PACKETIO_H
#define XIO_PACKETIO_H

#include <stddef.h>
#include <stdint.h>

struct onvm_nf_local_ctx;
struct onvm_pkt_meta;
struct rte_mbuf;
struct rte_mempool;
struct xio_sctp_endpoint;

/* Optional consumers can detect an executable that was built without X-IO. */
#ifdef XIO_PACKETIO_OPTIONAL
#define XIO_PACKETIO_API __attribute__((weak))
#else
#define XIO_PACKETIO_API
#endif

void xio_sctp_set_runtime(struct onvm_nf_local_ctx *, struct rte_mempool *);
int xio_sctp_dispatch(struct rte_mbuf *, struct onvm_pkt_meta *);
XIO_PACKETIO_API int xio_sctp_runtime_ready(void);
XIO_PACKETIO_API int xio_sctp_open(uint16_t peer_service,
    const uint32_t *local, unsigned nlocal, const uint32_t *peer,
    unsigned npeer, uint16_t port, struct xio_sctp_endpoint **out);
XIO_PACKETIO_API int xio_sctp_send(struct xio_sctp_endpoint *, const void *, size_t);
XIO_PACKETIO_API int xio_sctp_receive(struct xio_sctp_endpoint *, void *, size_t);
XIO_PACKETIO_API void xio_sctp_wait(struct xio_sctp_endpoint *, unsigned microseconds);
XIO_PACKETIO_API void xio_sctp_wake(struct xio_sctp_endpoint *);
XIO_PACKETIO_API void xio_sctp_close(struct xio_sctp_endpoint *);

#undef XIO_PACKETIO_API
#endif
