#define _GNU_SOURCE
#include "../packetio.h"
#include "onvm_nflib.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <rte_mbuf_dyn.h>

/* Exercise the real X-IO packet adapter without starting a live manager.
 * The stub captures the actual mbuf/TONF metadata passed to ONVM's TX API.
 */
static struct onvm_configuration config;
static struct rte_mbuf *sent;
static int fail_tx;
struct onvm_configuration *onvm_nflib_get_onvm_config(void) { return &config; }
int onvm_nflib_return_pkt(struct onvm_nf *nf, struct rte_mbuf *packet)
{
    assert(nf != NULL);
    if (fail_tx) { rte_pktmbuf_free(packet); return -ENOBUFS; }
    sent = packet;
    return 0;
}
static void incoming(struct rte_mbuf *packet, uint32_t local, uint32_t peer)
{
    unsigned char *p = rte_pktmbuf_mtod(packet, unsigned char *) + 14;
    memcpy(p + 12, &peer, 4); memcpy(p + 16, &local, 4);
}
static int dispatch(struct rte_mbuf *packet)
{
    struct onvm_pkt_meta *meta = onvm_get_pkt_meta(packet, config.dynfield_offset);
    return xio_sctp_dispatch(packet, meta);
}
int main(void)
{
    char *args[] = {"xio-packetio-test", "-l", "0", "--no-huge",
                   "--no-pci", "--no-shconf", "--no-telemetry"};
    assert(rte_eal_init(sizeof(args) / sizeof(args[0]), args) >= 0);
    struct rte_mbuf_dynfield field = {.name="xio_test_meta",
        .size=sizeof(struct onvm_pkt_meta), .align=__alignof__(struct onvm_pkt_meta)};
    config.dynfield_offset = rte_mbuf_dynfield_register(&field);
    assert(config.dynfield_offset >= 0);
    struct rte_mempool *pool = rte_pktmbuf_pool_create("xio_test_packets",
        1023, 0, 0, 2048, SOCKET_ID_ANY);
    assert(pool != NULL);
    struct onvm_nf nf = {0};
    struct onvm_nf_local_ctx ctx = {.nf=&nf};
    struct xio_sctp_endpoint *ep = NULL, *duplicate = NULL;
    uint32_t local = inet_addr("192.0.2.10"), peer = inet_addr("192.0.2.20");
    assert(xio_sctp_open(11,&local,1,&peer,1,38412,&ep) == -ENODEV);
    xio_sctp_set_runtime(&ctx, pool);
    assert(xio_sctp_open(0,&local,1,&peer,1,38412,&ep) == -EINVAL);
    assert(xio_sctp_open(11,&local,1,&peer,1,38412,&ep) == 0);
    assert(xio_sctp_open(11,&local,1,&peer,1,38412,&duplicate) == -EBUSY);

    unsigned char data[40] = {0x45}, output[1500];
    data[3]=sizeof(data); data[9]=IPPROTO_SCTP;
    memcpy(data+12,&local,4); memcpy(data+16,&peer,4);
    uint16_t port=htons(38412);
    memcpy(data+20,&port,2); memcpy(data+22,&port,2);
    unsigned available=rte_mempool_avail_count(pool);
    assert(xio_sctp_send(ep,data,sizeof(data)) == 0);
    assert(sent != NULL && rte_pktmbuf_pkt_len(sent) == sizeof(data)+14);
    struct onvm_pkt_meta *meta=onvm_get_pkt_meta(sent,config.dynfield_offset);
    assert(meta->action == ONVM_NF_ACTION_TONF && meta->destination == 11);
    assert(memcmp(rte_pktmbuf_mtod(sent,unsigned char *)+14,data,sizeof(data)) == 0);
    incoming(sent,local,peer);
    assert(dispatch(sent) == 0 && meta->action == ONVM_NF_ACTION_DROP);
    rte_pktmbuf_free(sent);
    assert(xio_sctp_receive(ep,output,sizeof(output)) == sizeof(data));
    assert(memcmp(output+12,&peer,4) == 0 && memcmp(output+16,&local,4) == 0);
    assert(xio_sctp_receive(ep,output,sizeof(output)) == -EAGAIN);
    assert(rte_mempool_avail_count(pool) == available);

    /* Existing TCP/UDP dispatch remains responsible for those protocols. */
    assert(xio_sctp_send(ep,data,sizeof(data)) == 0);
    rte_pktmbuf_mtod(sent,unsigned char *)[14+9]=IPPROTO_TCP;
    assert(dispatch(sent) == -1);
    rte_pktmbuf_free(sent);
    /* An unrelated SCTP peer must not reach this association. */
    assert(xio_sctp_send(ep,data,sizeof(data)) == 0);
    incoming(sent,local,inet_addr("192.0.2.99"));
    assert(dispatch(sent) == 0);
    rte_pktmbuf_free(sent);
    assert(xio_sctp_receive(ep,output,sizeof(output)) == -EAGAIN);
    fail_tx=1;
    assert(xio_sctp_send(ep,data,sizeof(data)) == -ENOBUFS);
    fail_tx=0;
    assert(rte_mempool_avail_count(pool) == available);

    /* Bounded RX buffering, FIFO order and no retained ONVM pool objects. */
    for (unsigned i=0;i<260;i++) {
        data[36]=(unsigned char)i;
        assert(xio_sctp_send(ep,data,sizeof(data)) == 0);
        incoming(sent,local,peer);
        assert(dispatch(sent) == 0);
        rte_pktmbuf_free(sent);
    }
    for (unsigned i=0;i<256;i++) {
        assert(xio_sctp_receive(ep,output,sizeof(output)) == sizeof(data));
        assert(output[36] == (unsigned char)i);
    }
    assert(xio_sctp_receive(ep,output,sizeof(output)) == -EAGAIN);
    assert(rte_mempool_avail_count(pool) == available);
    xio_sctp_close(ep);
    assert(xio_sctp_open(11,&local,1,&peer,1,38412,&ep) == 0);
    xio_sctp_close(ep);
    rte_mempool_free(pool);
    assert(rte_eal_cleanup() == 0);
    puts("PASS: X-IO native SCTP routing, filtering, backpressure and mbuf ownership");
    return 0;
}
