#include <pcap/pcap.h>

#define ETHERNET_HEADER 14
#define MIN_IP_HEADER 20
#define MIN_TCP_HEADER 20
#define LINUX_INTERFACE_NAME "eth0"

static pcap_t *g_handle = NULL;
volatile sig_atomic_t	g_signal = 0;

typedef struct fwd_ctx{
    pcap_t *handle;
    u_char inq_mac[6];
    u_char src_mac[6];
    u_char targ_mac[6];
    u_char src_ip[4];
    u_char targ_ip[4];
} t_fwd_ctx;
