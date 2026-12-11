/* Copyright (c) 2020 Wi-Fi Alliance                                                */

/* Traffic generator (iperf 2) control, shared by the DUT and test-platform builds.
 *
 * Both indigo_api_callback_dut.c and indigo_api_callback_tp.c call into this file.
 * The previous TG server handlers were copy-pasted between those two files; this
 * module exists so the client role, the process table and the command builder are
 * written once.
 */

#ifndef _TG_IPERF_H_
#define _TG_IPERF_H_

#include "indigo_packet.h"

/* API_TG_START : start an iperf server or client, selected by TLV_TG_ROLE. */
int tg_start_impl(struct packet_wrapper *req, struct packet_wrapper *resp);

/* API_TG_STOP : stop the instance on TLV_TG_SRV_PORT, or all when it is absent. */
int tg_stop_impl(struct packet_wrapper *req, struct packet_wrapper *resp);

/* API_TG_GET_STATS : read statistics for the instance on TLV_TG_SRV_PORT. */
int tg_get_stats_impl(struct packet_wrapper *req, struct packet_wrapper *resp);

/* API_TG_TIME_SYNC : chrony time sync for iperf --trip-times.
 * NTP client only (the testbed STA): TLV_TG_TIME_SYNC_ROLE must be "client". Syncs
 * this host's clock to TLV_TG_TIME_SYNC_SERVER_IP (the Endpoint) and then takes
 * every NTP source offline so no correction happens during the iperf run. */
int tg_time_sync_impl(struct packet_wrapper *req, struct packet_wrapper *resp);

/* Undo TG_TIME_SYNC: delete the Endpoint source and bring the configured NTP
 * sources back online. No-op if no sync ran. Called from the platform reset
 * (RESET_TYPE_INIT / RESET_TYPE_TEARDOWN). */
void tg_time_sync_restore(void);

/* Stop every tracked instance. Called from the device-reset path. */
void tg_stop_all(void);

#endif /* _TG_IPERF_H_ */
