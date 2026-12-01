package onvmpoller

/*
#include "packetio.h"
*/
import "C"

// SCTPPacketIOReady reports whether this process has joined the X-IO/ONVM NF
// runtime. An initialized DPDK EAL alone is not sufficient.
func SCTPPacketIOReady() bool { return C.xio_sctp_runtime_ready() != 0 }
