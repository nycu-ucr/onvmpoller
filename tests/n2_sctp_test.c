#define _GNU_SOURCE
/* Real usrsctp INIT/INIT-ACK through the new X-IO packet adapter. Only the
 * final ONVM TX boundary is captured; no live manager or NIC is involved. */
#include "../packetio.h"
#include "../../../lib/n2-transport/bridge.h"
#include "onvm_nflib.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <rte_mbuf_dyn.h>
#include <rte_memzone.h>

static struct onvm_configuration config;
static struct rte_mbuf *reply;
struct onvm_configuration *onvm_nflib_get_onvm_config(void) { return &config; }
int onvm_nflib_return_pkt(struct onvm_nf *nf, struct rte_mbuf *packet)
{
    assert(nf != NULL && reply == NULL);
    reply = packet;
    return 0;
}
static void put16(unsigned char *p, uint16_t value)
{
    p[0]=value>>8; p[1]=value;
}
static void put32(unsigned char *p, uint32_t value)
{
    p[0]=value>>24; p[1]=value>>16; p[2]=value>>8; p[3]=value;
}
static uint32_t crc32c(const unsigned char *p, size_t length)
{
    uint32_t crc=0xffffffff;
    for (size_t i=0;i<length;i++) {
        crc^=p[i];
        for (unsigned bit=0;bit<8;bit++) crc=(crc>>1)^((crc&1)?0x82f63b78:0);
    }
    return ~crc;
}
int main(void)
{
    char *args[]={"n2-xio-sctp-test","-l","0","--no-huge","--no-pci",
                  "--no-shconf","--no-telemetry"};
    assert(rte_eal_init(sizeof(args)/sizeof(args[0]),args)>=0);
    struct rte_mbuf_dynfield field={.name="n2_xio_test_meta",
        .size=sizeof(struct onvm_pkt_meta),.align=__alignof__(struct onvm_pkt_meta)};
    config.dynfield_offset=rte_mbuf_dynfield_register(&field);
    assert(config.dynfield_offset>=0);
    struct rte_mempool *pool=rte_pktmbuf_pool_create("n2_xio_packets",255,0,0,2048,SOCKET_ID_ANY);
    assert(pool != NULL);
    struct onvm_nf nf={0};
    struct onvm_nf_local_ctx ctx={.nf=&nf};
    uint32_t local=inet_addr("192.0.2.10"),peer=inet_addr("192.0.2.20");
    struct n2_endpoint *ep=NULL;
    assert(n2_open_xio("N2_XIO_TEST",1,&local,1,&peer,1,38412,0,15,&ep)==-ENODEV);
    xio_sctp_set_runtime(&ctx,pool);
    const struct rte_memzone *old=rte_memzone_reserve("N2_OLD_TEST",128,SOCKET_ID_ANY,0);
    assert(old != NULL);
    uint32_t old_header[]={0x4e325331U,3U,1U};
    memcpy(old->addr,old_header,sizeof(old_header));
    assert(n2_open_xio("N2_OLD_TEST",1,&local,1,&peer,1,38412,0,15,&ep)==-EPROTO);
    assert(n2_open_xio("N2_XIO_TEST",1,&local,1,&peer,1,38412,0,15,&ep)==0);
    assert(rte_ring_lookup("N2_XIO_TEST_0")==NULL);
    assert(rte_ring_lookup("N2_XIO_TEST_1")==NULL);

    /* A standards-shaped native IPv4/SCTP INIT with valid IPv4/CRC32C. */
    unsigned char ip[52]={0x45};
    put16(ip+2,sizeof(ip)); ip[8]=64; ip[9]=IPPROTO_SCTP;
    memcpy(ip+12,&peer,4); memcpy(ip+16,&local,4);
    unsigned char *sctp=ip+20;
    put16(sctp,38412); put16(sctp+2,38412);
    sctp[12]=1; put16(sctp+14,20); /* INIT */
    put32(sctp+16,0x11223344); put32(sctp+20,4*1024*1024);
    put16(sctp+24,2); put16(sctp+26,2); put32(sctp+28,1);
    uint32_t crc=crc32c(sctp,sizeof(ip)-20);
    for (unsigned i=0;i<4;i++) sctp[8+i]=(unsigned char)(crc>>(8*i));
    uint32_t sum=0;
    for (unsigned i=0;i<20;i+=2) sum+=((unsigned)ip[i]<<8)|ip[i+1];
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    put16(ip+10,(uint16_t)~sum);

    struct rte_mbuf *packet=rte_pktmbuf_alloc(pool);
    assert(packet != NULL);
    unsigned char *frame=(unsigned char *)rte_pktmbuf_append(packet,14+sizeof(ip));
    assert(frame != NULL);
    memset(frame,0,14); frame[12]=8;
    memcpy(frame+14,ip,sizeof(ip));
    struct onvm_pkt_meta *meta=onvm_get_pkt_meta(packet,config.dynfield_offset);
    assert(xio_sctp_dispatch(packet,meta)==0);
    rte_pktmbuf_free(packet);
    assert(n2_poll(ep)==1);
    assert(reply != NULL);
    meta=onvm_get_pkt_meta(reply,config.dynfield_offset);
    assert(meta->action==ONVM_NF_ACTION_TONF && meta->destination==15);
    unsigned char *out=rte_pktmbuf_mtod(reply,unsigned char *)+14;
    assert(out[9]==IPPROTO_SCTP && out[32]==2); /* INIT ACK, not a fake ACK */
    assert(memcmp(out+12,&local,4)==0 && memcmp(out+16,&peer,4)==0);
    unsigned char expected_tag[4]; put32(expected_tag,0x11223344);
    assert(memcmp(out+24,expected_tag,4)==0);
    rte_pktmbuf_free(reply);
    reply=NULL;
    n2_close(ep);
    assert(rte_mempool_avail_count(pool)==255);
    rte_mempool_free(pool);
    assert(rte_eal_cleanup()==0);
    puts("PASS: real SCTP INIT/INIT-ACK traverses X-IO/ONVM submission, no direct packet rings");
    return 0;
}
