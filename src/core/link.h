#ifndef VL_CORE_LINK_H
#define VL_CORE_LINK_H
#include <vlink/link.h>

vlink_link **vl_node_links(vlink_node *node, uint64_t *now);
void vl_links_step(vlink_link *links, uint64_t now);
uint64_t vl_links_due(const vlink_link *links);
int vl_links_own(const vlink_link *links, const vlink_session *session);
#ifndef VLINK_OMIT_FORWARD
vlink_result vl_forward_bind_link(vlink_node *node, vlink_link *link, const char *host,
                                  uint16_t port, const char *service, uint16_t *actual_port);
void vl_forward_unlink(vlink_node *node, vlink_link *link);
void vl_links_forget(vlink_link *links);
vlink_session *vl_link_online(const vlink_link *link);
#endif
#endif
