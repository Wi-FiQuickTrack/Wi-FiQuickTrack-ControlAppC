/* Copyright (c) 2020 Wi-Fi Alliance                                                */

/* Permission to use, copy, modify, and/or distribute this software for any         */
/* purpose with or without fee is hereby granted, provided that the above           */
/* copyright notice and this permission notice appear in all copies.                */

/* THE SOFTWARE IS PROVIDED 'AS IS' AND THE AUTHOR DISCLAIMS ALL                    */
/* WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                    */
/* WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL                     */
/* THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR                       */
/* CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING                        */
/* FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF                       */
/* CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT                       */
/* OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS                          */
/* SOFTWARE. */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>

#include "indigo_api.h"
#include "vendor_specific.h"
#include "utils.h"
#include "wpa_ctrl.h"
#include "indigo_api_callback.h"
#include "tg_iperf.h"
#include "hs2_profile.h"

struct sta_platform_config sta_hw_config = {PHYMODE_AUTO, CHWIDTH_AUTO, false, false};
struct interface_info* band_transmitter[16];
struct interface_info* band_first_wlan[16];

#ifdef _WTS_OPENWRT_
int rrm = 0, he_mu_edca = 0;
#endif

extern struct sockaddr_in *tool_addr;
extern wps_setting* get_vendor_wps_settings_for_ie_frag_test(enum wps_device_role role);
int additional_tp_id = 0;

#ifdef _OPENWRT_
int number_radio = 0;
#endif

void register_apis() {
    /* Basic */
    register_api(API_GET_IP_ADDR, NULL, get_ip_addr_handler);
    register_api(API_GET_MAC_ADDR, NULL, get_mac_addr_handler);
    register_api(API_GET_CONTROL_APP_VERSION, NULL, get_control_app_handler);
    register_api(API_SEND_LOOP_BACK_DATA, NULL, send_loopback_data_handler);
    register_api(API_STOP_LOOP_BACK_DATA, NULL, stop_loopback_data_handler);
    register_api(API_START_LOOP_BACK_SERVER, NULL, start_loopback_server);
    register_api(API_STOP_LOOP_BACK_SERVER, NULL, stop_loop_back_server_handler);
    /* TODO: API_CREATE_NEW_INTERFACE_BRIDGE_NETWORK */
    register_api(API_ASSIGN_STATIC_IP, NULL, assign_static_ip_handler);
    register_api(API_START_DHCP, NULL, start_dhcp_handler);
    register_api(API_STOP_DHCP, NULL, stop_dhcp_handler);
    register_api(API_GET_WSC_CRED, NULL, get_wsc_cred_handler);
    register_api(API_STA_SEND_ICON_REQ, NULL, send_sta_icon_req_handler);
    register_api(API_SEND_ARP_MSGS, NULL, send_arp_handler);
    /* AP */
    register_api(API_AP_START_UP, NULL, start_ap_handler);
    register_api(API_AP_STOP, NULL, stop_ap_handler);
    register_api(API_AP_CONFIGURE, NULL, configure_ap_handler);
    register_api(API_AP_SET_MCS_RATES, NULL, set_ap_mcs_rates_handler);
    register_api(API_AP_SET_HW_OFFLOAD, NULL, set_ap_hw_offload_handler);
    /* STA */
    register_api(API_STA_ASSOCIATE, NULL, associate_sta_handler);
    register_api(API_STA_CONFIGURE, NULL, configure_sta_handler);
    register_api(API_STA_DISCONNECT, NULL, stop_sta_handler);
    register_api(API_STA_START_UP, NULL, start_up_sta_handler);
    register_api(API_STA_SET_PHY_MODE, NULL, set_sta_phy_mode_handler);
    register_api(API_STA_SET_DRIVER_PARAM, NULL, set_sta_driver_param_handler);
    register_api(API_STA_SET_CHANNEL_WIDTH, NULL, set_sta_channel_width_handler);
    register_api(API_STA_POWER_SAVE, NULL, set_sta_power_save_handler);
    register_api(API_P2P_START_UP, NULL, start_up_p2p_handler);
    register_api(API_STA_INJECT_START, NULL, set_sta_inject_start_handler);
    register_api(API_STA_INJECT_FRAME, NULL, set_sta_inject_frame_handler);
    register_api(API_STA_INJECT_STOP, NULL, set_sta_inject_stop_handler);
    register_api(API_TG_START, NULL, start_tg_handler);
    register_api(API_TG_STOP, NULL, stop_tg_handler);
    register_api(API_TG_GET_STATS, NULL, get_tg_stats_handler);
    register_api(API_TG_TIME_SYNC, NULL, tg_time_sync_tp_handler);
    register_api(API_STA_SWITCH_LINK, NULL, switch_sta_link_tp_handler);
}

static int get_control_app_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    char buffer[S_BUFFER_LEN];
#ifdef _VERSION_
    snprintf(buffer, sizeof(buffer), "%s", _VERSION_);
#else
    snprintf(buffer, sizeof(buffer), "%s", TLV_VALUE_APP_VERSION);
#endif
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, TLV_VALUE_STATUS_OK);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(TLV_VALUE_OK), TLV_VALUE_OK);
    fill_wrapper_tlv_bytes(resp, TLV_TEST_PLATFORM_APP_VERSION, 
        strlen(buffer), buffer);
    return 0;
}

/*
 * void (*callback_fn)(void *), callback of active wlans iterator
 */
void upload_wlan_hapd_conf(void *if_info) {
    struct interface_info *wlan = (struct interface_info *) if_info;
    char buffer[S_BUFFER_LEN], conf_name[128];
    int id = 0;

    if (tool_addr != NULL) {
        id = additional_tp_id & 0x0F;
        if (id != 0) {
            memset(conf_name, 0, sizeof(conf_name));
            snprintf(conf_name, sizeof(conf_name),"/tmp/hostapd_%s_add_tp_%d.conf", wlan->ifname, id);

            memset(buffer, 0, sizeof(buffer));
            snprintf(buffer, sizeof(buffer),"cp %s %s 1>/dev/null 2>/dev/null", wlan->hapd_conf_file, conf_name);
            system(buffer);

            http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, HAPD_UPLOAD_API, conf_name);
            sleep(1);

            snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", conf_name);
            system(buffer);

            for (int j = 1; j <= wlan->link_number; j++) {
                char link_file[64];

                memset(conf_name, 0, sizeof(conf_name));
                snprintf(conf_name, sizeof(conf_name),"/tmp/hostapd_%s_link%d_add_tp_%d.conf", wlan->ifname, j, id);

                snprintf(link_file, sizeof(link_file),
                    "%s/hostapd_%s_link%d.conf", HAPD_CONF_FILE_DEFAULT_PATH, wlan->ifname, j);
                memset(buffer, 0, sizeof(buffer));
                snprintf(buffer, sizeof(buffer),"cp %s %s 1>/dev/null 2>/dev/null", link_file, conf_name);
                system(buffer);

                http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, HAPD_UPLOAD_API, conf_name);
                sleep(1);

                snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", conf_name);
                system(buffer);
            }
        } else {
            http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, HAPD_UPLOAD_API, wlan->hapd_conf_file);
            sleep(1);
            for (int j = 1; j <= wlan->link_number; j++) {
                char link_file[64];
                snprintf(link_file, sizeof(link_file),
                    "%s/hostapd_%s_link%d.conf", HAPD_CONF_FILE_DEFAULT_PATH, wlan->ifname, j);
                http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, HAPD_UPLOAD_API, link_file);
                sleep(1);
            }
        }
    }
}

// RESP: {<ResponseTLV.STATUS: 40961>: '0', <ResponseTLV.MESSAGE: 40960>: 'AP stop completed : Hostapd service is inactive.'} 
static int stop_ap_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int len = 0, reset = 0, id = 0;
    char buffer[S_BUFFER_LEN], reset_type[16], log_name[128];
    char *parameter[] = {"pidof", get_hapd_exec_file(), NULL};
    char *message = NULL;
    int status = TLV_VALUE_STATUS_NOT_OK;
    struct tlv_hdr *tlv = NULL;

    /* TLV: RESET_TYPE */
    tlv = find_wrapper_tlv_by_id(req, TLV_RESET_TYPE);
    memset(reset_type, 0, sizeof(reset_type));
    if (tlv) {
        memcpy(reset_type, tlv->value, tlv->len);
        reset = atoi(reset_type);
        indigo_logger(LOG_LEVEL_DEBUG, "Reset Type: %d", reset);
    }

    if (reset == RESET_TYPE_INIT) {
        open_tc_app_log();
        len = unlink(get_hapd_conf_file());
        if (len) {
            indigo_logger(LOG_LEVEL_DEBUG, "Failed to remove hostapd.conf");
        }

        /* clean the log */
        snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", HAPD_LOG_FILE);
        system(buffer);
        memset(buffer, 0, sizeof(buffer));
#ifdef _WTS_OPENWRT_
        /* Reset uci configurations */
        snprintf(buffer, sizeof(buffer), "uci -q delete wireless.wifi0.country");
        system(buffer);

        snprintf(buffer, sizeof(buffer), "uci -q delete wireless.wifi1.country");
        system(buffer);

        system("uci -q delete wireless.@wifi-iface[0].own_ie_override");
        system("uci -q delete wireless.@wifi-iface[1].own_ie_override");
#endif
    }

    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", get_hapd_exec_file());
    system(buffer);
    sleep(2);

#ifndef _OPENWRT_
    len = system("rfkill unblock wlan");
    if (len) {
        indigo_logger(LOG_LEVEL_DEBUG, "Failed to run rfkill unblock wlan");
    }
    sleep(1);
#endif

    len = pipe_command(buffer, sizeof(buffer), "/bin/pidof", parameter);
    if (len) {
        message = TLV_VALUE_HOSTAPD_STOP_NOT_OK;
    } else {
        message = TLV_VALUE_HOSTAPD_STOP_OK;
        status = TLV_VALUE_STATUS_OK;
    }

    /* Test case teardown case */
    if (reset == RESET_TYPE_TEARDOWN) {
        /* TLV: TEST_PLATFORM_ID */
        tlv = find_wrapper_tlv_by_id(req, TLV_TEST_PLATFORM_ID);
        memset(buffer, 0, sizeof(buffer));
        if (tlv) {
            memcpy(buffer, tlv->value, tlv->len);
            additional_tp_id = atoi(buffer);
            id = additional_tp_id & 0x0F;
            indigo_logger(LOG_LEVEL_DEBUG, "AP test platform id: %d", id);
        }

        /* Send hostapd conf and log to Tool */
        if (tool_addr != NULL) {
            if (id != 0) {
                memset(log_name, 0, sizeof(log_name));
                snprintf(log_name, sizeof(log_name),"/tmp/hostapd_add_tp_%d.log", id);

                memset(buffer, 0, sizeof(buffer));
                snprintf(buffer, sizeof(buffer),"cp %s %s 1>/dev/null 2>/dev/null", HAPD_LOG_FILE, log_name);
                system(buffer);

                iterate_all_wlan_interfaces(upload_wlan_hapd_conf);
                sleep(1);
                http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, HAPD_UPLOAD_API, log_name);

                snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", HAPD_LOG_FILE);
                system(buffer);
            } else {
                iterate_all_wlan_interfaces(upload_wlan_hapd_conf);
                sleep(1);
                http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, HAPD_UPLOAD_API, HAPD_LOG_FILE);
            }
        } else {
            indigo_logger(LOG_LEVEL_ERROR, "Can't get tool IP address");
        }
        
        reset_bridge(get_wlans_bridge());
        reset_interface_ip(get_wireless_interface());
    }
    /* reset additional_tp_id */
    additional_tp_id = 0;

    stop_loopback_data(NULL);

    /* reset interfaces info */
    clear_interfaces_resource();
    memset(band_transmitter, 0, sizeof(band_transmitter));
    memset(band_first_wlan, 0, sizeof(band_first_wlan));

    if (reset == RESET_TYPE_TEARDOWN) {
        close_tc_app_log();
    }

    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
   
    return 0;
}

#ifdef _RESERVED_
/* The function is reserved for the defeault hostapd config */
#define HOSTAPD_DEFAULT_CONFIG_SSID                 "QuickTrack"
#define HOSTAPD_DEFAULT_CONFIG_CHANNEL              "36"
#define HOSTAPD_DEFAULT_CONFIG_HW_MODE              "a"
#define HOSTAPD_DEFAULT_CONFIG_WPA_PASSPHRASE       "12345678"
#define HOSTAPD_DEFAULT_CONFIG_IEEE80211N           "1"
#define HOSTAPD_DEFAULT_CONFIG_WPA                  "2"
#define HOSTAPD_DEFAULT_CONFIG_WPA_KEY_MGMT         "WPA-PSK"
#define HOSTAPD_DEFAULT_CONFIG_RSN_PAIRWISE         "CCMP"

static void append_hostapd_default_config(struct packet_wrapper *wrapper) {
    if (find_wrapper_tlv_by_id(wrapper, TLV_SSID) == NULL) {
        add_wrapper_tlv(wrapper, TLV_SSID, strlen(HOSTAPD_DEFAULT_CONFIG_SSID), HOSTAPD_DEFAULT_CONFIG_SSID);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_CHANNEL) == NULL) {
        add_wrapper_tlv(wrapper, TLV_CHANNEL, strlen(HOSTAPD_DEFAULT_CONFIG_CHANNEL), HOSTAPD_DEFAULT_CONFIG_CHANNEL);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_HW_MODE) == NULL) {
        add_wrapper_tlv(wrapper, TLV_HW_MODE, strlen(HOSTAPD_DEFAULT_CONFIG_HW_MODE), HOSTAPD_DEFAULT_CONFIG_HW_MODE);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_WPA_PASSPHRASE) == NULL) {
        add_wrapper_tlv(wrapper, TLV_WPA_PASSPHRASE, strlen(HOSTAPD_DEFAULT_CONFIG_WPA_PASSPHRASE), HOSTAPD_DEFAULT_CONFIG_WPA_PASSPHRASE);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_IEEE80211_N) == NULL) {
        add_wrapper_tlv(wrapper, TLV_IEEE80211_N, strlen(HOSTAPD_DEFAULT_CONFIG_IEEE80211N), HOSTAPD_DEFAULT_CONFIG_IEEE80211N);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_WPA) == NULL) {
        add_wrapper_tlv(wrapper, TLV_WPA, strlen(HOSTAPD_DEFAULT_CONFIG_WPA), HOSTAPD_DEFAULT_CONFIG_WPA);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_WPA_KEY_MGMT) == NULL) {
        add_wrapper_tlv(wrapper, TLV_WPA_KEY_MGMT, strlen(HOSTAPD_DEFAULT_CONFIG_WPA_KEY_MGMT), HOSTAPD_DEFAULT_CONFIG_WPA_KEY_MGMT);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_RSN_PAIRWISE) == NULL) {
        add_wrapper_tlv(wrapper, TLV_RSN_PAIRWISE, strlen(HOSTAPD_DEFAULT_CONFIG_RSN_PAIRWISE), HOSTAPD_DEFAULT_CONFIG_RSN_PAIRWISE);
    }
}
#endif /* _RESERVED_ */

static void add_mu_edca_params(char *output) {
    strcat(output, "he_mu_edca_ac_be_aifsn=0\n");
    strcat(output, "he_mu_edca_ac_be_ecwmin=15\n");
    strcat(output, "he_mu_edca_ac_be_ecwmax=15\n");
    strcat(output, "he_mu_edca_ac_be_timer=255\n");
    strcat(output, "he_mu_edca_ac_bk_aifsn=0\n");
    strcat(output, "he_mu_edca_ac_bk_aci=1\n");
    strcat(output, "he_mu_edca_ac_bk_ecwmin=15\n");
    strcat(output, "he_mu_edca_ac_bk_ecwmax=15\n");
    strcat(output, "he_mu_edca_ac_bk_timer=255\n");
    strcat(output, "he_mu_edca_ac_vi_aifsn=0\n");
    strcat(output, "he_mu_edca_ac_vi_aci=2\n");
    strcat(output, "he_mu_edca_ac_vi_ecwmin=15\n");
    strcat(output, "he_mu_edca_ac_vi_ecwmax=15\n");
    strcat(output, "he_mu_edca_ac_vi_timer=255\n");
    strcat(output, "he_mu_edca_ac_vo_aifsn=0\n");
    strcat(output, "he_mu_edca_ac_vo_aci=3\n");
    strcat(output, "he_mu_edca_ac_vo_ecwmin=15\n");
    strcat(output, "he_mu_edca_ac_vo_ecwmax=15\n");
    strcat(output, "he_mu_edca_ac_vo_timer=255\n");
}

static void generate_large_vs_elem(char *buf, size_t buf_size, int vs_size) {
    int i = 0, cur_size = 0;
    char oui[] =  "506f9a";
    int base_subtype = 0xe0;
    int full_count, last_size;
    int shift_bytes = 0, length;
    char payload[BUFFER_LEN];

    if (vs_size < 6) {
        indigo_logger(LOG_LEVEL_ERROR, "Vendor Specific Element Size should >= 6");
        return;
    }

    /* Pattern: dd + length + oui + subtype + payload(250) - total 256 bytes */
    full_count = vs_size / 256;
    last_size = vs_size % 256;
    if (last_size < 6 && last_size != 0) {
        /* Make sure last vs elem has >= 6 bytes */
        /* Move 10 bytes of last complete vs elem to last vs elem */
        shift_bytes = 1;
    }
    for (i = 0; i < full_count; i++) {
        if (shift_bytes && i == full_count - 1) {
            length = 240;
        } else {
            length = 250;
        }
        sprintf(payload, "%x%x%s%x", 0xdd, length + 4, oui, base_subtype);
        strcat(buf, payload);
        for (int j = 0; j < length; j++) {
            sprintf(payload + 2*j, "%02x", j);
        }
        cur_size += length + 6;
        strcat(buf, payload);
        base_subtype++;
    }
    if (last_size == 0)
        return;

    sprintf(payload, "%x%02x%s%x", 0xdd, vs_size - cur_size - 2, oui, base_subtype);
    strcat(buf, payload);

    payload[0] = 0;
    for (i = 0; i < vs_size - cur_size - 6; i++) {
        sprintf(payload + 2*i, "%02x", i);
    }
    strcat(buf, payload);
}

static int generate_hostapd_config(char *output, int output_size, struct packet_wrapper *wrapper, struct interface_info* wlanp) {
    int i, ctrl_iface = 0;
    char buffer[S_BUFFER_LEN], cfg_item[2*S_BUFFER_LEN];
#ifdef _WTS_OPENWRT_
    char wifi_name[16], band[16], country[16];
    int enable_n = 0, enable_ac = 0, enable_ax = 0;
    int channel = 0, ht40 = 0, chwidth = 0;
    char value[16], ie_override[256];
    int wlan_id = 0;

    memset(country, 0, sizeof(country));
    memset(ie_override, 0, sizeof(ie_override));
#endif

    struct tlv_to_config_name* cfg = NULL;
    struct tlv_hdr *tlv = NULL;
    int has_owe = 0, enable_hs20 = 0;
    struct tlv_to_profile *profile = NULL;
    int semicolon_list_size = sizeof(semicolon_list) / sizeof(struct tlv_to_config_name);
    int hs20_icons_attached = 0;
    int enable_wps = 0, is_g_mode = 0, is_a_mode = 0, use_mbss = 0;
    int bss_load_tlv = 0;
    int perform_wps_ie_frag = 0;
    int is_multiple_bssid = 0;
    char sae_passwd[32], sae_pk_mod[64], sae_pk_file[16], sae_pk[S_BUFFER_LEN];
    int enable_sae_pk = 0;
    int is_akm24_enabled = 0;
    int enable_ft = 0;
    int mld_ap = 0, mld_random_link_addr = 0, assoc_enc = 0;

#if HOSTAPD_SUPPORT_MBSSID
    if ((wlanp->mbssid_enable && !wlanp->transmitter) || (band_first_wlan[wlanp->band] && !wlanp->link_number)) {
        sprintf(output, "bss=%s\n", wlanp->ifname);
        is_multiple_bssid = 1;
    } else
        sprintf(output, "ctrl_interface_group=0\ninterface=%s\n", wlanp->ifname);
#else
    sprintf(output, "ctrl_interface_group=0\ninterface=%s\n", wlanp->ifname);
#endif

#ifdef _RESERVED_
    /* The function is reserved for the defeault hostapd config */
    append_hostapd_default_config(wrapper);
#endif

    for (i = 0; i < wrapper->tlv_num; i++) {
        tlv = wrapper->tlv[i];
        memset(buffer, 0, sizeof(buffer));
        memset(cfg_item, 0, sizeof(cfg_item));

#ifdef _OPENWRT_
        if (number_radio != 1) {
            /* skip 11be configuration when the testbed AP is not Wi-Fi 7 AP */
            cfg = find_tlv_11be_config(tlv->id);
            if (cfg) {
                indigo_logger(LOG_LEVEL_INFO, "Skip AP configuration name: TLV ID 0x%04x due to testbed AP is not Wi-Fi 7 AP", tlv->id);
                continue;
            }
            if (tlv->id == TLV_WPA_KEY_MGMT) {
                if (strcmp(tlv->value, "SAE SAE-EXT-KEY") == 0) {
                    indigo_logger(LOG_LEVEL_INFO, "Remove AKM 24 setting due to testbed AP is not Wi-Fi 7 AP");
                    strcat(output, "wpa_key_mgmt=SAE\n");
                    is_akm24_enabled = 1;
                } else if (strcmp(tlv->value, "SAE WPA-PSK SAE-EXT-KEY") == 0) {
                    indigo_logger(LOG_LEVEL_INFO, "Remove AKM 24 setting from WPA3-transition mode due to testbed AP is not Wi-Fi 7 AP");
                    strcat(output, "wpa_key_mgmt=SAE WPA-PSK\n");
                    is_akm24_enabled = 1;
                }
                continue;
            }

            if (tlv->id == TLV_RSN_PAIRWISE && (strcmp(tlv->value, "CCMP GCMP-256") == 0) && is_akm24_enabled) {
                indigo_logger(LOG_LEVEL_INFO, "Remove GCMP-256 for AKM 24 setting due to testbed AP is not Wi-Fi7 AP");
                strcat(output, "rsn_pairwise=CCMP\n");
                continue;
            }
        }
#endif

        /* channel will be configured on the first wlan */
        if (is_multiple_bssid && (tlv->id == TLV_CHANNEL)) {
            continue;
        }

        /* This is used when hostapd will use multiple lines to 
         * configure multiple items in the same configuration parameter
         * (use semicolon to separate multiple configurations) */
        cfg = find_generic_tlv_config(tlv->id, semicolon_list, semicolon_list_size);
        if (cfg) {
            char *token = NULL, *delimit = ";";

            memcpy(buffer, tlv->value, tlv->len);
            token = strtok(buffer, delimit);
 
            while(token != NULL) {
                sprintf(cfg_item, "%s=%s\n", cfg->config_name, token);
                strcat(output, cfg_item);
                token = strtok(NULL, delimit);
            }
            continue;
        }

        if (tlv->id == TLV_BSS_IDENTIFIER) {
            use_mbss = 1;
        }

        if (tlv->id == TLV_HW_MODE && tlv->value) {
            if (!strncmp(tlv->value, "a", 1)) {
                is_a_mode = 1;
            } else if (!(strncmp(tlv->value, "g", 1))) {
                is_g_mode = 1;
            }
        }

        if (tlv->id == TLV_HESSID && strstr(tlv->value, "self")) {
            char mac_addr[64];

            memset(mac_addr, 0, sizeof(mac_addr));
            get_mac_address(mac_addr, sizeof(mac_addr), get_wireless_interface());
            sprintf(cfg_item, "hessid=%s\n", mac_addr);
            strcat(output, cfg_item);
            continue;
        }

        /* profile config */
        profile = find_tlv_hs2_profile(tlv->id);
        if (profile) {
            char *hs2_config = 0;
            memcpy(buffer, tlv->value, tlv->len);

            if (((tlv->id == TLV_OSU_PROVIDERS_LIST) || (tlv->id == TLV_OPERATOR_ICON_METADATA)) && (!hs20_icons_attached)) {
                attach_hs20_icons(output);
                hs20_icons_attached = 1;
            }

            if (tlv->id == TLV_BSSLOAD_ENABLE) {
                bss_load_tlv = 1;
            }

            if (atoi(buffer) > profile->size) {
                indigo_logger(LOG_LEVEL_ERROR, "profile index out of bound!: %d, array_size:%d", atoi(buffer), profile->size);
            } else {
                hs2_config = (char *)profile->profile[atoi(buffer)];
            }

            sprintf(cfg_item, "%s", hs2_config);
            strcat(output, cfg_item);
            continue;
        }

        /* wps settings */
        if (tlv->id == TLV_PERFORM_WPS_IE_FRAG) {
            perform_wps_ie_frag = 1;
        }

        /* wps settings */
        if (tlv->id == TLV_WPS_ENABLE) {
            int j;
            wps_setting *s = NULL;

            enable_wps = 1;
            memcpy(buffer, tlv->value, tlv->len);
            if (perform_wps_ie_frag == 1)
                s = get_vendor_wps_settings_for_ie_frag_test(WPS_AP);
            else
                s = get_vendor_wps_settings(WPS_AP);
            if (!s) {
                indigo_logger(LOG_LEVEL_ERROR, "Failed to get AP WPS settings.");
                continue;
            }
            if (atoi(buffer) == WPS_ENABLE_OOB) {
                /* WPS OOB: Out-of-Box */
                for (j = 0; j < AP_SETTING_NUM; j++) {
                    memset(cfg_item, 0, sizeof(cfg_item));
                    sprintf(cfg_item, "%s=%s\n", s[j].wkey, s[j].value);
                    strcat(output, cfg_item);
                }
                indigo_logger(LOG_LEVEL_INFO, "AP Configure WPS: OOB.");
            } else if (atoi(buffer) == WPS_ENABLE_NORMAL) {
                /* WPS Normal: Configure manually. */
                for (j = 0; j < AP_SETTING_NUM; j++) {
                    memset(cfg_item, 0, sizeof(cfg_item));
                    /* set wps state */
                    if (atoi(s[j].attr) == atoi(WPS_OOB_ONLY)) {
                        if (!(memcmp(s[j].wkey, WPS_OOB_STATE, strlen(WPS_OOB_STATE)))) {
                            /* set wps state to Configured compulsorily */
                            sprintf(cfg_item, "%s=%s\n", s[j].wkey, WPS_OOB_CONFIGURED);
                        }
                    }
                    /* set wps common settings */
                    if (atoi(s[j].attr) ==  atoi(WPS_COMMON)) {
                        sprintf(cfg_item, "%s=%s\n", s[j].wkey, s[j].value);
                    }
                    strcat(output, cfg_item);
                }
                indigo_logger(LOG_LEVEL_INFO, "AP Configure WPS: Manually Configured.");
            } else {
                indigo_logger(LOG_LEVEL_ERROR, "Unknown WPS TLV value: %d (TLV ID 0x%04x)", atoi(buffer), tlv->id);
            }
            continue;
        }

        if (tlv->id == TLV_SAE_PASSWORD) {
            memset(sae_passwd, 0, sizeof(sae_passwd));
            memcpy(sae_passwd, tlv->value, tlv->len);
            enable_sae_pk = 1;
            continue;
        }
        if (tlv->id == TLV_SAE_PK_MODIFIER) {
            memset(sae_pk_mod, 0, sizeof(sae_pk_mod));
            memcpy(sae_pk_mod, tlv->value, tlv->len);
            continue;
        }
        if (tlv->id == TLV_SAE_PK_FILE) {
            FILE *pfile;
            char pk_line[128];

            memset(sae_pk, 0, sizeof(sae_pk));
            memset(sae_pk_file, 0, sizeof(sae_pk_file));
            memcpy(sae_pk_file, tlv->value, tlv->len);
            /* Get SAE PK from the assgined file */
            sprintf(buffer,"%s%s", SAE_PK_FILE_PATH, sae_pk_file);
            pfile = fopen(buffer, "r");
            if (pfile == NULL) {
                indigo_logger(LOG_LEVEL_ERROR, "Can not find SAE_PK key file");
                return 0;
            }
            /* Skip Begin line */
            fgets(pk_line, sizeof(pk_line), pfile);
            while( fgets(pk_line, sizeof(pk_line),pfile) != NULL) {
                /* Last line: -----END .. */
                if (strncmp(pk_line ,"-----", 5)) {
                    strncat(sae_pk, pk_line, strlen(pk_line)-1);
                } else {
                    break;
                }
            }
            fclose(pfile);
            continue;
        }

        if (tlv->id == TLV_LARGE_BEACON_VS_SIZE) {
            /* Need 2 * vs_size array for hex string VS element */
            char value[16], vs_conf[4096+32], vs_elem[4096];
            int vs_size;

            memset(value, 0, sizeof(value));
            memcpy(value, tlv->value, tlv->len);
            vs_size = atoi(value);
            vs_elem[0] = 0;
            generate_large_vs_elem(vs_elem, sizeof(vs_elem), vs_size);
            sprintf(vs_conf, "vendor_elements=%s\n", vs_elem);
            strcat(output, vs_conf);
            continue;
        }

        if (tlv->id == TLV_MLD_RANDOM_LINK_ADDR) {
            if (tlv->len > 0 && tlv->value[0] == '1')
                mld_random_link_addr = 1;
            continue;
        }

        if ((tlv->id == TLV_ASSOC_FRAME_ENCRYPTION || tlv->id == TLV_PMKSA_CACHING_PRIVACY) &&
            tlv->len > 0 && tlv->value[0] == '1')
            assoc_enc = 1;

        cfg = find_tlv_config(tlv->id);
        if (!cfg) {
            indigo_logger(LOG_LEVEL_ERROR, "Unknown AP configuration name: TLV ID 0x%04x", tlv->id);
            continue;
        }

        /* wps eap fragment size */
        if (tlv->id == TLV_EAP_FRAG_SIZE) {
            memcpy(buffer, tlv->value, tlv->len);
            sprintf(cfg_item, "%s=%s\n", cfg->config_name, buffer);
            strcat(output, cfg_item);
        }

#ifdef _WTS_OPENWRT_
        if (tlv->id == TLV_HW_MODE) {
            memset(band, 0, sizeof(band));
            memcpy(band, tlv->value, tlv->len);
        }

        if (tlv->id == TLV_IEEE80211_N) {
            memset(value, 0, sizeof(value));
            memcpy(value, tlv->value, tlv->len);
            enable_n = atoi(value);
        }

        if (tlv->id == TLV_IEEE80211_AC) {
            memset(value, 0, sizeof(value));
            memcpy(value, tlv->value, tlv->len);
            enable_ac = atoi(value);
        }

        if (tlv->id == TLV_IEEE80211_AX) {
            memset(value, 0, sizeof(value));
            memcpy(value, tlv->value, tlv->len);
            enable_ax = atoi(value);
            continue;
        }

        if (tlv->id == TLV_CHANNEL) {
            memset(value, 0, sizeof(value));
            memcpy(value, tlv->value, tlv->len);
            channel = atoi(value);
        }

        if (tlv->id == TLV_HE_OPER_CHWIDTH || tlv->id == TLV_VHT_OPER_CHWIDTH) {
            memset(value, 0, sizeof(value));
            memcpy(value, tlv->value, tlv->len);
            chwidth = atoi(value);
        }

        if (tlv->id == TLV_HT_CAPB && strstr(tlv->value, "40")) {
            ht40 = 1;
        }

        if (tlv->id == TLV_COUNTRY_CODE) {
            memcpy(country, tlv->value, tlv->len);
            continue;
        }

        if (tlv->id == TLV_HE_MU_EDCA) {
            he_mu_edca = 1;
            continue;
        }

        if (tlv->id == TLV_IEEE80211_D || tlv->id == TLV_IEEE80211_H ||
            tlv->id == TLV_HE_OPER_CHWIDTH || tlv->id == TLV_HE_OPER_CENTR_FREQ)
            continue;

        if (tlv->id == TLV_IE_OVERRIDE) {
            memcpy(ie_override, tlv->value, tlv->len);
        }
#endif
        if (tlv->id == TLV_WPA_KEY_MGMT && strstr(tlv->value, "OWE")) {
            has_owe = 1;
        }

        if (tlv->id == TLV_WPA_KEY_MGMT && 
            (strstr(tlv->value, "FT-PSK") || strstr(tlv->value, "FT-SAE") || strstr(tlv->value, "FT-SAE-EXT-KEY") 
            || strstr(tlv->value, "FT-EAP") || strstr(tlv->value, "FT-EAP-SHA384")) ) {
            enable_ft = 1;
        }

        if (tlv->id == TLV_HS20 && strstr(tlv->value, "1")) {
            enable_hs20 = 1;
        }

        if (tlv->id == TLV_OWE_TRANSITION_BSS_IDENTIFIER) {
            struct bss_identifier_info bss_info;
            struct interface_info *wlan;
            int bss_identifier;
            char bss_identifier_str[8];
            memset(&bss_info, 0, sizeof(bss_info));
            memset(bss_identifier_str, 0, sizeof(bss_identifier_str));
            memcpy(bss_identifier_str, tlv->value, tlv->len);
            bss_identifier = atoi(bss_identifier_str);
            parse_bss_identifier(bss_identifier, &bss_info);
            wlan = get_wireless_interface_info(bss_info.band, bss_info.identifier);
            if (NULL == wlan) {
                wlan = assign_wireless_interface_info(&bss_info);
            }
            indigo_logger(LOG_LEVEL_DEBUG, "TLV_OWE_TRANSITION_BSS_IDENTIFIER: TLV_BSS_IDENTIFIER 0x%x identifier %d mapping ifname %s\n", 
                    bss_identifier,
                    bss_info.identifier,
                    wlan ? wlan->ifname : "n/a"
                    );
            if (wlan) {
                memcpy(buffer, wlan->ifname, strlen(wlan->ifname));
                sprintf(cfg_item, "%s=%s\n", cfg->config_name, buffer);
                strcat(output, cfg_item);
                if (has_owe) {
                    memset(cfg_item, 0, sizeof(cfg_item));
                    sprintf(cfg_item, "ignore_broadcast_ssid=1\n");
                    strcat(output, cfg_item);
                }
            }
        } else {
            memcpy(buffer, tlv->value, tlv->len);
            /* FILS discovery enable to set max interval 20 */
            if (tlv->id == TLV_HE_FILS_DISCOVERY_TX)
                snprintf(buffer, sizeof(buffer), "20");
            sprintf(cfg_item, "%s=%s\n", cfg->config_name, buffer);
            strcat(output, cfg_item);
        }

        if (tlv->id == TLV_CONTROL_INTERFACE) {
            ctrl_iface = 1;
            memset(buffer, 0, sizeof(buffer));
            memcpy(buffer, tlv->value, tlv->len);
            set_hapd_ctrl_path(buffer);
        }
        if (tlv->id == TLV_HE_MU_EDCA)
            add_mu_edca_params(output);

        if (tlv->id == TLV_MLD_AP)
            mld_ap = 1;
    }

    /* Keep Wlan IF MAC as bssid when mld is enable.
     * With MLD_RANDOM_LINK_ADDR, skip bssid so hostapd keeps the Wlan IF MAC
     * as the AP MLD MAC and assigns a random link address (BSSID).
     * Checked after the loop since the TLV order is not fixed. */
    if (mld_ap && !wlanp->link_number && !mld_random_link_addr) {
        char mac_addr[32];
        get_mac_address(mac_addr, sizeof(mac_addr), wlanp->ifname);
        sprintf(buffer, "bssid=%s\n", mac_addr);
        strcat(output, buffer);
    }

    /* Testbed AP: advertise and use (Re)Association frame encryption even if
     * the driver does not report support for it (hostapd CONFIG_WFA option) */
    if (assoc_enc)
        strcat(output, "wfa_ignore_assoc_enc_drv_capa=1\n");

    /* add rf band according to TLV_BSS_IDENTIFIER/TLV_HW_MODE/TLV_WPS_ENABLE */
    if (enable_wps) {
        if (use_mbss) {
            /* The wps test for mbss should always be dual concurrent. */
            strcat(output, "wps_rf_bands=ag\n");
        } else {
            if (is_a_mode) {
                strcat(output, "wps_rf_bands=a\n");
            } else if (is_g_mode) {
                strcat(output, "wps_rf_bands=g\n");
            }
        }
    }

    if (ctrl_iface == 0) {
        indigo_logger(LOG_LEVEL_ERROR, "No Remote UDP ctrl interface TLV for TP");
        return 0;
    }
#if HOSTAPD_SUPPORT_MBSSID
    if (wlanp->mbssid_enable && wlanp->transmitter) {
#ifdef HOSTAPD_SUPPORT_MBSSID_WAR
        strcat(output, "multiple_bssid=1\n");
#else
        strcat(output, "mbssid=1\n");
#endif
    }
#endif
    if (enable_hs20) {
        strcat(output, "hs20_release=3\n");
        strcat(output, "manage_p2p=1\n");
        strcat(output, "allow_cross_connection=0\n");
        strcat(output, "hs20_deauth_req_timeout=3\n");
        if (bss_load_tlv == 0) {
            strcat(output, "bss_load_update_period=100\n");
        }
    }

    if (enable_ft) {
        strcat(output, "nas_identifier=nas.example.com\n");
    }

    if (enable_sae_pk) {
        sprintf(cfg_item, "sae_password=%s|pk=%s:%s\n", sae_passwd, sae_pk_mod, sae_pk);
        strcat(output, cfg_item);
    }

#ifdef _WTS_OPENWRT_
    if (!strncmp(band, "a", 1)) {
        snprintf(wifi_name, sizeof(wifi_name), "wifi0");
        wlan_id = 0;
        if (enable_ax) {
            snprintf(buffer, sizeof(buffer), "uci set wireless.%s.hwmode=\'11axa\'", wifi_name);
        } else if (enable_ac) {
            snprintf(buffer, sizeof(buffer), "uci set wireless.%s.hwmode=\'11ac\'", wifi_name);
        } else if (enable_n) {
            snprintf(buffer, sizeof(buffer), "uci set wireless.%s.hwmode=\'11na\'", wifi_name);
        } else {
            snprintf(buffer, sizeof(buffer), "uci set wireless.%s.hwmode=\'11a\'", wifi_name);
        }
        system(buffer);

        if (enable_n) {
            if (chwidth == 2) {
                snprintf(buffer, sizeof(buffer), "uci set wireless.%s.htmode=\'HT160\'", wifi_name);
            } else if (chwidth == 0){
                if (ht40)
                    snprintf(buffer, sizeof(buffer), "uci set wireless.%s.htmode=\'HT40\'", wifi_name);
                else
                    snprintf(buffer, sizeof(buffer), "uci set wireless.%s.htmode=\'HT20\'", wifi_name);
            } else {
                snprintf(buffer, sizeof(buffer), "uci set wireless.%s.htmode=\'HT80\'", wifi_name);
            }
            system(buffer);
        }
    } else if (!strncmp(band, "b", 1)) {
        snprintf(wifi_name, sizeof(wifi_name), "wifi1");
        wlan_id = 1;
        snprintf(buffer, sizeof(buffer), "uci set wireless.%s.hwmode=\'11b\'", wifi_name);
        system(buffer);
    } else if (!strncmp(band, "g", 1)) {
        snprintf(wifi_name, sizeof(wifi_name), "wifi1");
        wlan_id = 1;
        if (enable_ax) {
            snprintf(buffer, sizeof(buffer), "uci set wireless.%s.hwmode=\'11axg\'", wifi_name);
        } else if (enable_n) {
            snprintf(buffer, sizeof(buffer), "uci set wireless.%s.hwmode=\'11ng\'", wifi_name);
        } else {
            snprintf(buffer, sizeof(buffer), "uci set wireless.%s.hwmode=\'11g\'", wifi_name);
        }
        system(buffer);

        if (enable_n) {
            snprintf(buffer, sizeof(buffer), "uci set wireless.%s.htmode=\'HT20\'", wifi_name);
            system(buffer);
        }
    }
    if (strlen(country) > 0) {
        snprintf(buffer, sizeof(buffer), "uci set wireless.%s.country=\'%s\'", wifi_name, country);
        system(buffer);
    }
    snprintf(buffer, sizeof(buffer), "uci set wireless.%s.channel=\'%d\'", wifi_name, channel);
    system(buffer);
    if (strlen(ie_override) > 0) {
        sprintf(buffer, "uci set wireless.@wifi-iface[%d].own_ie_override=%s", wlan_id, ie_override);
        system(buffer);
    }

    system("uci commit");
#endif

    return strlen(output);
}

// RESP: {<ResponseTLV.STATUS: 40961>: '0', <ResponseTLV.MESSAGE: 40960>: 'DUT configured as AP : Configuration file created'} 
static int configure_ap_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int band, len;
    char hw_mode_str[8], op_class[8];
    char buffer[L_BUFFER_LEN], ifname[S_BUFFER_LEN];
    char *message = "DUT configured as AP : Configuration file created";
    struct tlv_hdr *tlv;
    struct interface_info* wlan = NULL;
    char bss_identifier_str[16];
    struct bss_identifier_info bss_info;
    int bss_identifier = 0;

    memset(buffer, 0, sizeof(buffer));
    tlv = find_wrapper_tlv_by_id(req, TLV_BSS_IDENTIFIER);
    memset(&bss_info, 0, sizeof(bss_info));
    if (tlv) {
        /* Multiple wlans configure must carry TLV_BSS_IDENTIFIER */
        memset(bss_identifier_str, 0, sizeof(bss_identifier_str));
        memcpy(bss_identifier_str, tlv->value, tlv->len);
        bss_identifier = atoi(bss_identifier_str);
        parse_bss_identifier(bss_identifier, &bss_info);
        wlan = get_wireless_interface_info(bss_info.band, bss_info.identifier);
        if (NULL == wlan) {
            wlan = assign_wireless_interface_info(&bss_info);
        }
        if (wlan && bss_info.mbssid_enable) {
            configure_ap_enable_mbssid();
            if (bss_info.transmitter) {
                band_transmitter[bss_info.band] = wlan;
            }
        }
        indigo_logger(LOG_LEVEL_DEBUG, "TLV_BSS_IDENTIFIER 0x%x band %d multiple_bssid %d transmitter %d identifier %d mld_link %d\n",
               bss_identifier,
               bss_info.band,
               bss_info.mbssid_enable,
               bss_info.transmitter,
               bss_info.identifier,
               bss_info.mld_link
               );
    } else {
        /* Single wlan case */
        tlv = find_wrapper_tlv_by_id(req, TLV_HW_MODE);
        if (tlv)
        {
            memset(hw_mode_str, 0, sizeof(hw_mode_str));
            memcpy(hw_mode_str, tlv->value, tlv->len);
            if (!strncmp(hw_mode_str, "a", 1)) {
                band = BAND_5GHZ;
                tlv = find_wrapper_tlv_by_id(req, TLV_OP_CLASS);
                if (tlv) {
                    memset(op_class, 0, sizeof(op_class));
                    memcpy(op_class, tlv->value, tlv->len);
                    if (atoi(op_class) >= OP_CLASS_6G_20 && atoi(op_class) <= OP_CLASS_6G_160)
                        band = BAND_6GHZ;
                }
            } else {
                band = BAND_24GHZ;
            }
            /* Single wlan use ID 1 */
            bss_info.band = band;
            bss_info.identifier = 1;
            wlan = assign_wireless_interface_info(&bss_info);
        }
    }
    if (wlan) {
        indigo_logger(LOG_LEVEL_DEBUG, "ifname %s hostapd conf file %s\n", 
               wlan ? wlan->ifname : "n/a",
               wlan ? wlan->hapd_conf_file: "n/a"
               );
        len = generate_hostapd_config(buffer, sizeof(buffer), req, wlan);
        if (len)
        {
#if HOSTAPD_SUPPORT_MBSSID
            if (bss_info.mbssid_enable && !bss_info.transmitter) {
                if (band_transmitter[bss_info.band]) {
                    indigo_logger(LOG_LEVEL_DEBUG, "Append bss conf to %s", band_transmitter[bss_info.band]->hapd_conf_file);
                    append_file(band_transmitter[bss_info.band]->hapd_conf_file, buffer, len);
                }
                memset(wlan->hapd_conf_file, 0, sizeof(wlan->hapd_conf_file));
            }
            else if (band_first_wlan[bss_info.band]) {
                indigo_logger(LOG_LEVEL_DEBUG, "Append bss conf to %s", band_first_wlan[bss_info.band]->hapd_conf_file);
                append_file(band_first_wlan[bss_info.band]->hapd_conf_file, buffer, len);
                memset(wlan->hapd_conf_file, 0, sizeof(wlan->hapd_conf_file));
            }
            else
#endif
                if (wlan->link_number) {
                    char link_file[64];
                    snprintf(link_file, sizeof(link_file),
                        "%s/hostapd_%s_link%d.conf", HAPD_CONF_FILE_DEFAULT_PATH, wlan->ifname, wlan->link_number);
                    write_file(link_file, buffer, len);
                } else
                    write_file(wlan->hapd_conf_file, buffer, len);
        }

        if (!band_first_wlan[bss_info.band]) {
            /* For the first configured ap */
            band_first_wlan[bss_info.band] = wlan;
        }
    }
    show_wireless_interface_info();

#ifdef _WTS_OPENWRT_
    /* Handle the platform dependency */
    tlv = find_wrapper_tlv_by_id(req, TLV_MBO);
    rrm = tlv ? 1 : 0;
#endif

    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, len > 0 ? TLV_VALUE_STATUS_OK : TLV_VALUE_STATUS_NOT_OK);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

// RESP: {<ResponseTLV.STATUS: 40961>: '0', <ResponseTLV.MESSAGE: 40960>: 'AP is up : Hostapd service is active'}
static int start_ap_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    char *message = TLV_VALUE_HOSTAPD_START_OK;
    char buffer[S_BUFFER_LEN], g_ctrl_iface[64], log_level[TLV_VALUE_SIZE];
    int len;
    struct tlv_hdr *tlv;
    int swap_hostapd = 0;
    struct bss_identifier_info bss_info;
    char bss_identifier_str[16];
    int bss_identifier = 0;
    struct interface_info* wlan = NULL;

    sprintf(g_ctrl_iface, "%s", get_hapd_global_ctrl_path());

    /* TLV: DEBUG_LEVEL */
    tlv = find_wrapper_tlv_by_id(req, TLV_DEBUG_LEVEL);
    memset(log_level, 0, sizeof(log_level));
    if (tlv) {
        memcpy(log_level, tlv->value, tlv->len);
    }

    memset(&bss_info, 0, sizeof(bss_info));
    tlv = find_wrapper_tlv_by_id(req, TLV_BSS_IDENTIFIER);
    if (tlv) {
        memset(bss_identifier_str, 0, sizeof(bss_identifier_str));
        memcpy(bss_identifier_str, tlv->value, tlv->len);
        bss_identifier = atoi(bss_identifier_str);
        parse_bss_identifier(bss_identifier, &bss_info);

        indigo_logger(LOG_LEVEL_DEBUG, "TLV_BSS_IDENTIFIER 0x%x identifier %d band %d\n",
               bss_identifier,
               bss_info.identifier,
               bss_info.band);
        wlan = get_wireless_interface_info(bss_info.band, bss_info.identifier);
    }

    if (strlen(log_level)) {
        set_hostapd_debug_level(get_debug_level(atoi(log_level)));
    }

#ifdef _OPENWRT_
#ifdef _WTS_OPENWRT_
    // Apply radio configurations via native hostpad
    system("hostapd -g /var/run/hostapd/global -B -P /var/run/hostapd-global.pid");
    sleep(1);
    system("wifi down");
    sleep(2);
    system("wifi up");
    sleep(3);
    system("killall hostapd >/dev/null 2>/dev/null");
    sleep(2);

    // Apply runtime configuratoins before hostapd starts.
    // DFS wait again if apply this after hostapd starts.
    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "cfg80211tool %s rrm %d", get_wireless_interface(), rrm);
    system(buffer);
    // Workaround for data IOT issue
    if (he_mu_edca == 0) {
        memset(buffer, 0, sizeof(buffer));
        sprintf(buffer, "cfg80211tool %s he_ul_ofdma 0", get_wireless_interface());
        system(buffer);
        memset(buffer, 0, sizeof(buffer));
        sprintf(buffer, "cfg80211tool %s he_ul_mimo 0", get_wireless_interface());
        system(buffer);
    } else // Reset to Disable
        he_mu_edca = 0;
    // Avoid target assert during channel switch
    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "cfg80211tool %s twt_responder 0", get_wireless_interface());
    system(buffer);
#endif
#endif
    sprintf(buffer, "%s -B -t -P /var/run/hostapd.pid -g %s %s -f %s %s",
        get_hapd_full_exec_path(),
        g_ctrl_iface,
        get_hostapd_debug_arguments(),
        HAPD_LOG_FILE,
        wlan ? wlan->hapd_conf_file :get_all_hapd_conf_files(&swap_hostapd));
    indigo_logger(LOG_LEVEL_DEBUG, "%s", buffer);
    len = system(buffer);
    sleep(1);

    bridge_init(get_wlans_bridge());

    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, len == 0 ? TLV_VALUE_STATUS_OK : TLV_VALUE_STATUS_NOT_OK);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

// Bytes to DUT : 01 50 06 00 ed ff ff 00 55 0c 31 39 32 2e 31 36 38 2e 31 30 2e 33
// RESP :{<ResponseTLV.STATUS: 40961>: '0', <ResponseTLV.MESSAGE: 40960>: 'Static Ip successfully assigned to wireless interface'}
static int assign_static_ip_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int len = 0;
    char buffer[64];
    struct tlv_hdr *tlv = NULL;
    char *ifname = NULL;
    char *message = TLV_VALUE_ASSIGN_STATIC_IP_OK;
    char message_buf[S_BUFFER_LEN];

    memset(buffer, 0, sizeof(buffer));
    tlv = find_wrapper_tlv_by_id(req, TLV_STATIC_IP);
    if (tlv) {
        memcpy(buffer, tlv->value, tlv->len);
    } else {
        message = "Failed.";
        goto response;
    }

    if (is_bridge_created()) {
#ifdef SUPPORT_THROUGHPUT_TEST
        indigo_logger(LOG_LEVEL_INFO, "Skip Assign static IP in AP");
        goto response;
#endif
        ifname = get_wlans_bridge();
    } else {
        ifname = get_wireless_interface();
    }

    /* Release IP address from interface */
    reset_interface_ip(ifname);
    /* Bring up interface */
    control_interface(ifname, "up");
    /* Set IP address with network mask */
    strcat(buffer, "/24");
    len = set_interface_ip(ifname, buffer);
    if (len) {
        message = TLV_VALUE_ASSIGN_STATIC_IP_NOT_OK;
    } else {
        snprintf(message_buf, sizeof(message_buf), "Static IP successfully assigned to interface %s", ifname);
        message = message_buf;
    }

response:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, len == 0 ? TLV_VALUE_STATUS_OK : TLV_VALUE_STATUS_NOT_OK);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int get_ip_addr_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = NULL;
    char buffer[64];
    struct tlv_hdr *tlv = NULL;
    char value[16], if_name[32], ipver[8];
    int role = 0, ipv6 = 0;
    int (*find_ip)(char *, int, char *) = find_interface_ip;

    memset(value, 0, sizeof(value));
    tlv = find_wrapper_tlv_by_id(req, TLV_ROLE);
    if (tlv) {
            memcpy(value, tlv->value, tlv->len);
            role = atoi(value);
    }

    memset(ipver, 0, sizeof(ipver));
    tlv = find_wrapper_tlv_by_id(req, TLV_IP_VERSION);
    if (tlv) {
        memcpy(ipver, tlv->value, tlv->len);
        if (ipver[0] == '6') {
            ipv6 = 1;
            find_ip = find_interface_ip6;
        }
    }

    if (role == DUT_TYPE_P2PUT && get_p2p_group_if(if_name, sizeof(if_name)) == 0 && find_ip(buffer, sizeof(buffer), if_name)) {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_OK;
    } else if (find_ip(buffer, sizeof(buffer), get_wlans_bridge())) {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_OK;
    } else if (find_ip(buffer, sizeof(buffer), get_wireless_interface())) {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_OK;
    } else {
        status = TLV_VALUE_STATUS_NOT_OK;
        message = TLV_VALUE_NOT_OK;
    }

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    if (status == TLV_VALUE_STATUS_OK) {
        fill_wrapper_tlv_bytes(resp, TLV_TEST_PLATFORM_WLAN_IP_ADDR, strlen(buffer), buffer);
    }
    return 0;
}

// Bytes to DUT : 01 50 01 00 ee ff ff 
// ACK:  Bytes from DUT : 01 00 01 00 ee ff ff a0 01 01 30 a0 00 15 41 43 4b 3a 20 43 6f 6d 6d 61 6e 64 20 72 65 63 65 69 76 65 64 
// RESP: {<ResponseTLV.STATUS: 40961>: '0', <ResponseTLV.MESSAGE: 40960>: '9c:b6:d0:19:40:c7', <ResponseTLV.DUT_MAC_ADDR: 40963>: '9c:b6:d0:19:40:c7'} 
static int get_mac_addr_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    char mac_addr[S_BUFFER_LEN];
    struct bss_identifier_info bss_info;
    char bss_identifier_str[16];
    int bss_identifier = 0;
    struct tlv_hdr *tlv;
    struct interface_info* wlan = NULL;
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    char role[16];
    char band[S_BUFFER_LEN];
    int mld_ap = 0;

    memset(band, 0, sizeof(band));
    tlv = find_wrapper_tlv_by_id(req, TLV_BAND);
    if (tlv)
        memcpy(band, tlv->value, tlv->len);
    tlv = find_wrapper_tlv_by_id(req, TLV_MLD_AP);
    if (tlv)
        mld_ap = 1;

    memset(role, 0, sizeof(role));
    tlv = find_wrapper_tlv_by_id(req, TLV_ROLE);
    if (tlv)
        memcpy(role, tlv->value, tlv->len);

    memset(&bss_info, 0, sizeof(bss_info));
    tlv = find_wrapper_tlv_by_id(req, TLV_BSS_IDENTIFIER);
    if (tlv) {
        memset(bss_identifier_str, 0, sizeof(bss_identifier_str));
        memcpy(bss_identifier_str, tlv->value, tlv->len);
        bss_identifier = atoi(bss_identifier_str);
        parse_bss_identifier(bss_identifier, &bss_info);

        indigo_logger(LOG_LEVEL_DEBUG, "TLV_BSS_IDENTIFIER 0x%x identifier %d band %d\n",
               bss_identifier,
               bss_info.identifier,
               bss_info.band);
        wlan = get_wireless_interface_info(bss_info.band, bss_info.identifier);
        if (wlan) {
            get_mac_address(mac_addr, sizeof(mac_addr), wlan->ifname);
            indigo_logger(LOG_LEVEL_DEBUG, "Get mac_addr %s\n", mac_addr);
            status = TLV_VALUE_STATUS_OK;
            message = TLV_VALUE_OK;
        }
    } else if (atoi(role) == DUT_TYPE_STAUT && mld_ap && strlen(band)) {
        if (get_sta_mld_link_mac(mac_addr, sizeof(mac_addr), band) == 0) {
            status = TLV_VALUE_STATUS_OK;
            message = TLV_VALUE_OK;
        } else {
            status = TLV_VALUE_STATUS_NOT_OK;
            message = "Unable to get STA link mac address for the given band";
        }
    } else if (atoi(role) == DUT_TYPE_APUT && mld_ap && strlen(band)) {
        get_mld_link_mac(mac_addr, sizeof(mac_addr), band);
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_OK;
    } else {
        if (atoi(role) == DUT_TYPE_P2PUT) {
            /* Get P2P GO/Client or Device MAC */
            if (get_p2p_mac_addr(mac_addr, sizeof(mac_addr))) {
                indigo_logger(LOG_LEVEL_ERROR, "Failed to get TP P2P MAC address!");
                get_mac_address(mac_addr, sizeof(mac_addr), get_wireless_interface());
            }
        } else {
            get_mac_address(mac_addr, sizeof(mac_addr), get_wireless_interface());
        }

        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_OK;
    }

    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    if (status == TLV_VALUE_STATUS_OK) {
        fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(mac_addr), mac_addr);
        fill_wrapper_tlv_bytes(resp, TLV_DUT_MAC_ADDR, strlen(mac_addr), mac_addr);
    } else {
        fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    }

    return 0;
}

/* Tool will send this API to stop continuous data */
static int stop_loopback_data_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    char recv_count[16], send_count[16];
    int recvd, sent;

    recvd = stop_loopback_data(&sent);
    indigo_logger(LOG_LEVEL_INFO, "Stop continuous loopdata data, send: %d receive: %d",
                  sent, recvd);
    snprintf(recv_count, sizeof(recv_count), "%d", recvd);
    snprintf(send_count, sizeof(send_count), "%d", sent);
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, TLV_VALUE_STATUS_OK);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(TLV_VALUE_LOOP_BACK_STOP_OK), TLV_VALUE_LOOP_BACK_STOP_OK);
    fill_wrapper_tlv_bytes(resp, TLV_LOOP_BACK_DATA_RECEIVED, strlen(recv_count), recv_count);
    fill_wrapper_tlv_bytes(resp, TLV_LOOP_BACK_DATA_SENT, strlen(send_count), send_count);

    return 0;
}

static int send_loopback_data_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    struct tlv_hdr *tlv;
    char dst_ip[64];
    char dut_port[32];
    char rate[16], pkt_count[16], pkt_size[16], recv_count[16], pkt_type[16], sta_mac[32];
    int status = TLV_VALUE_STATUS_NOT_OK, recvd = 0;
    char *message = TLV_VALUE_SEND_LOOPBACK_DATA_NOT_OK;

    /* TLV: TLV_DUT_IP_ADDRESS */
    memset(dst_ip, 0, sizeof(dst_ip));
    tlv = find_wrapper_tlv_by_id(req, TLV_DUT_IP_ADDRESS);
    if (tlv) {
        memcpy(dst_ip, tlv->value, tlv->len);
    } else {
        /* TLV: TLV_TP_IP_ADDRESS */
        tlv = find_wrapper_tlv_by_id(req, TLV_TP_IP_ADDRESS);
        if (tlv) {
            memcpy(dst_ip, tlv->value, tlv->len);
        } else {
            goto done;
        }
    }
    memset(dut_port, 0, sizeof(dut_port));
    tlv = find_wrapper_tlv_by_id(req, TLV_DUT_UDP_PORT);
    if (tlv) {
        memcpy(dut_port, tlv->value, tlv->len);
    } else {
        goto done;
    }

    memset(rate, 0, sizeof(rate));
    tlv = find_wrapper_tlv_by_id(req, TLV_PACKET_RATE);
    if (tlv) {
        memcpy(rate, tlv->value, tlv->len);
    } else {
        snprintf(rate, sizeof(rate), "1");
    }

    memset(pkt_count, 0, sizeof(pkt_count));
    tlv = find_wrapper_tlv_by_id(req, TLV_PACKET_COUNT);
    if (tlv) {
        memcpy(pkt_count, tlv->value, tlv->len);
    } else {
        snprintf(pkt_count, sizeof(pkt_count), "10");
    }

    memset(pkt_size, 0, sizeof(pkt_size));
    tlv = find_wrapper_tlv_by_id(req, TLV_PACKET_SIZE);
    if (tlv) {
        memcpy(pkt_size, tlv->value, tlv->len);
    } else {
        snprintf(pkt_size, sizeof(pkt_size), "1000");
    }

    memset(pkt_type, 0, sizeof(pkt_type));
    tlv = find_wrapper_tlv_by_id(req, TLV_PACKET_TYPE);
    if (tlv) {
        memcpy(pkt_type, tlv->value, tlv->len);
    } else {
        snprintf(pkt_type, sizeof(pkt_type), "udp");
    }

    /* TLV: TLV_ADDRESS */
    memset(sta_mac, 0, sizeof(sta_mac));
    tlv = find_wrapper_tlv_by_id(req, TLV_ADDRESS);
    if (tlv) {
        memcpy(sta_mac, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_DEBUG, "TLV_ADDRESS value: %s", sta_mac);
        /* add arp entry for workaround in test platform */
        if (is_bridge_created()) {
            add_arp_entry(dst_ip, sta_mac, get_wlans_bridge());
        } else {
            add_arp_entry(dst_ip, sta_mac, get_wireless_interface());
        }
    } else {
        /* Detect and delete existing ARP entry for STAUT randomized MAC */
        detect_del_arp_entry(dst_ip);
    }

    /* Start loopback */
    snprintf(recv_count, sizeof(recv_count), "0");

    if (strcmp(pkt_type, "icmp") == 0) {
        recvd = send_icmp_data(dst_ip, atoi(pkt_count), atoi(pkt_size), atof(rate));
    } else if (strcmp(pkt_type, "udp") == 0) {
        recvd = send_udp_data(dst_ip, atoi(dut_port), atoi(pkt_count), atoi(pkt_size), atof(rate));
    }

    /* -1 : Continuous data case uses timer and directly reply OK */
    if (recvd > 0 || atoi(pkt_count) == -1) {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_SEND_LOOPBACK_DATA_OK;
        snprintf(recv_count, sizeof(recv_count), "%d", recvd);
    }
done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    fill_wrapper_tlv_bytes(resp, TLV_LOOP_BACK_DATA_RECEIVED, strlen(recv_count), recv_count);

    return 0;
}

static int start_loopback_server(struct packet_wrapper *req, struct packet_wrapper *resp) {
    struct tlv_hdr *tlv;
    char local_ip[256];
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_LOOPBACK_SVR_START_NOT_OK;
    char tool_udp_port[16];
    char if_name[32], ipver[8];
    int ipv6 = 0;
    int (*find_ip)(char *, int, char *) = find_interface_ip;

    memset(ipver, 0, sizeof(ipver));
    tlv = find_wrapper_tlv_by_id(req, TLV_IP_VERSION);
    if (tlv) {
        memcpy(ipver, tlv->value, tlv->len);
        if (ipver[0] == '6') {
            ipv6 = 1;
            find_ip = find_interface_ip6;
        }
    }

    /* Find network interface. If P2P Group or bridge exists, then use it. Otherwise, it uses the initiation value. */
    memset(local_ip, 0, sizeof(local_ip));
    if (get_p2p_group_if(if_name, sizeof(if_name)) == 0 && find_ip(local_ip, sizeof(local_ip), if_name)) {
        indigo_logger(LOG_LEVEL_DEBUG, "use %s", if_name);
    } else if (find_ip(local_ip, sizeof(local_ip), get_wlans_bridge())) {
        indigo_logger(LOG_LEVEL_DEBUG, "use %s", get_wlans_bridge());
    } else if (find_ip(local_ip, sizeof(local_ip), get_wireless_interface())) {
        indigo_logger(LOG_LEVEL_DEBUG, "use %s", get_wireless_interface());
// #ifdef __TEST__
    } else if (find_ip(local_ip, sizeof(local_ip), "eth0")) {
        indigo_logger(LOG_LEVEL_DEBUG, "use %s", "eth0");
// #endif /* __TEST__ */
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "No available interface");
        goto done;
    }
    /* Start loopback */
    if (!loopback_server_start(local_ip, tool_udp_port, LOOPBACK_TIMEOUT)) {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_LOOPBACK_SVR_START_OK;
    }
done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    fill_wrapper_tlv_bytes(resp, TLV_LOOP_BACK_SERVER_PORT, strlen(tool_udp_port), tool_udp_port);

    return 0;
}

// RESP: {<ResponseTLV.STATUS: 40961>: '0', <ResponseTLV.MESSAGE: 40960>: 'Loopback server in idle state'}
static int stop_loop_back_server_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    /* Stop loopback */
    if (loopback_server_status()) {
        loopback_server_stop();
    }
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, TLV_VALUE_STATUS_OK);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(TLV_VALUE_LOOP_BACK_STOP_OK), TLV_VALUE_LOOP_BACK_STOP_OK);

    return 0;
}

static int send_arp_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    struct tlv_hdr *tlv;
    char target_ip[64];
    char rate[16], arp_count[16], recv_count[16];
    int status = TLV_VALUE_STATUS_NOT_OK, recvd = 0, send = 0, ipv6 = 0;
    char *message = TLV_VALUE_BROADCAST_ARP_TEST_NOT_OK;

    /* TLV: TLV_ARP_TARGET_IP */
    memset(target_ip, 0, sizeof(target_ip));
    tlv = find_wrapper_tlv_by_id(req, TLV_ARP_TARGET_IP);
    if (tlv) {
        memcpy(target_ip, tlv->value, tlv->len);
    } else {
        goto done;
    }

    /* TLV: TLV_ARP_FRAME_COUNT */
    memset(arp_count, 0, sizeof(arp_count));
    tlv = find_wrapper_tlv_by_id(req, TLV_ARP_FRAME_COUNT);
    if (tlv) {
        memcpy(arp_count, tlv->value, tlv->len);
    } else {
        snprintf(arp_count, sizeof(arp_count), "2");
    }
    send = atoi(arp_count);

    /* TLV_ARP_TRANSMISSION_RATE */
    memset(rate, 0, sizeof(rate));
    tlv = find_wrapper_tlv_by_id(req, TLV_ARP_TRANSMISSION_RATE);
    if (tlv) {
        memcpy(rate, tlv->value, tlv->len);
    } else {
        snprintf(rate, sizeof(rate), "1");
    }

    if (strchr(target_ip, ':')) {
        ipv6 = 1;
    }

    /* Send the group-addressed probes: broadcast ARP on IPv4, NDP Neighbor
     * Solicitation to ff02::1 on IPv6. */
    memset(recv_count, 0, sizeof(recv_count));
    if (ipv6) {
        recvd = send_multicast_ns(target_ip, &send, atoi(rate));
    } else {
        recvd = send_broadcast_arp(target_ip, &send, atoi(rate));
    }
    if (recvd < 0) {
        /* Setup failures: bad target, no link-local or socket error */
        recvd = 0;
        send = 0;
    }
    snprintf(recv_count, sizeof(recv_count), "%d", recvd);
    if (send > 0) {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_BROADCAST_ARP_TEST_OK;
    } else if (!ipv6 && (atoi(arp_count) == 0 || atoi(arp_count) == -1)) {
        /* Continuous (0) and stop (-1) are IPv4-only for the time being. */
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_BROADCAST_ARP_TEST_OK;
    }
done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    //fill_wrapper_tlv_byte(resp, TLV_ARP_SENT_NUM, send);
    fill_wrapper_tlv_bytes(resp, TLV_ARP_RECV_NUM, strlen(recv_count), recv_count);

    return 0;
}

int delete_sta_if = 0;
static int stop_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int len = 0, reset = 0, id = 0;
    char buffer[S_BUFFER_LEN*2], reset_type[16];
    char log_name[128], conf_name[128];
    char *parameter[] = {"pidof", get_wpas_exec_file(), NULL};
    char *message = NULL;
    struct tlv_hdr *tlv = NULL;
    static int reconf_count = 0;

    /* TLV: RESET_TYPE */
    tlv = find_wrapper_tlv_by_id(req, TLV_RESET_TYPE);
    memset(reset_type, 0, sizeof(reset_type));
    if (tlv) {
        memcpy(reset_type, tlv->value, tlv->len);
        reset = atoi(reset_type);
        indigo_logger(LOG_LEVEL_DEBUG, "Reset Type: %d", reset);
    }

    /* Undo TG_TIME_SYNC at test teardown, or at INIT after an aborted test.
     * Not on RECONFIGURE or a plain stop (mid-test). */
    if (reset == RESET_TYPE_INIT || reset == RESET_TYPE_TEARDOWN)
        tg_time_sync_restore();
    if (reset == RESET_TYPE_INIT) {
        open_tc_app_log();
        len = unlink(get_wpas_conf_file());
        if (len) {
            indigo_logger(LOG_LEVEL_DEBUG, "Failed to remove wpa_supplicant.conf");
        }

        /* clean the log */
        snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", WPAS_LOG_FILE);
        system(buffer);
    }

    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", get_wpas_exec_file());
    system(buffer);
    sleep(2);

    /* Test case teardown case */
    if (reset == RESET_TYPE_TEARDOWN) {
        /* TLV: TEST_PLATFORM_ID */
        tlv = find_wrapper_tlv_by_id(req, TLV_TEST_PLATFORM_ID);
        memset(buffer, 0, sizeof(buffer));
        if (tlv) {
            memcpy(buffer, tlv->value, tlv->len);
            additional_tp_id = atoi(buffer);
            id = additional_tp_id & 0x0F;
            indigo_logger(LOG_LEVEL_DEBUG, "STA test platform id: %d", id);
        }

        /* Send supplicant conf and log to Tool */
        if (tool_addr != NULL) {
            if (id != 0) {
                memset(conf_name, 0, sizeof(conf_name));
                memset(log_name, 0, sizeof(log_name));
                snprintf(conf_name, sizeof(conf_name),"/tmp/wpa_supplicant_add_tp_%d.conf", id);
                snprintf(log_name, sizeof(log_name),"/tmp/supplicant_add_tp_%d.log", id);

                memset(buffer, 0, sizeof(buffer));
                snprintf(buffer, sizeof(buffer),"cp %s %s 1>/dev/null 2>/dev/null", get_wpas_conf_file(), conf_name);
                system(buffer);

                snprintf(buffer, sizeof(buffer),"cp %s %s 1>/dev/null 2>/dev/null", WPAS_LOG_FILE, log_name);
                system(buffer);

                http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, WPAS_UPLOAD_API, conf_name);
                sleep(1);
                http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, WPAS_UPLOAD_API, log_name);

                snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", conf_name);
                system(buffer);
                snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", log_name);
                system(buffer);
            } else {
                http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, WPAS_UPLOAD_API, get_wpas_conf_file());
                sleep(1);
                http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, WPAS_UPLOAD_API, WPAS_LOG_FILE);
            }
        } else {
            indigo_logger(LOG_LEVEL_ERROR, "Can't get tool IP address");
        }

        if (sta_hw_config.chwidth != CHWIDTH_AUTO) {
            if (sta_hw_config.phymode != PHYMODE_AUTO) {
                indigo_logger(LOG_LEVEL_DEBUG, "Reset STA PHY mode in teardown");
                sta_hw_config.phymode_isset = true;
                sta_hw_config.phymode = PHYMODE_AUTO;
                set_phy_mode();
            }
            indigo_logger(LOG_LEVEL_DEBUG, "Reset STA channel width in teardown");
            sta_hw_config.chwidth_isset = true;
            sta_hw_config.chwidth = CHWIDTH_AUTO;
            set_channel_width();
        }
        reconf_count = 0;
    }

    if (reset == RESET_TYPE_RECONFIGURE) {
        /* TLV: TEST_PLATFORM_ID */
        tlv = find_wrapper_tlv_by_id(req, TLV_TEST_PLATFORM_ID);
        memset(buffer, 0, sizeof(buffer));
        if (tlv) {
            memcpy(buffer, tlv->value, tlv->len);
            additional_tp_id = atoi(buffer);
            id = additional_tp_id & 0x0F;
            indigo_logger(LOG_LEVEL_DEBUG, "STA test platform id: %d", id);
        }
        reconf_count++;

        /* Upload intermediate supplicant conf and log to Tool */
        if (tool_addr != NULL) {
            memset(conf_name, 0, sizeof(conf_name));
            memset(log_name, 0, sizeof(log_name));

            if (id != 0) {
                snprintf(conf_name, sizeof(conf_name),"/tmp/wpa_supplicant_add_tp_%d_reconf_%d.conf", id, reconf_count);
                snprintf(log_name, sizeof(log_name),"/tmp/supplicant_add_tp_%d_reconf_%d.log", id, reconf_count);
            } else {
                snprintf(conf_name, sizeof(conf_name),"/tmp/wpa_supplicant_reconf_%d.conf", reconf_count);
                snprintf(log_name, sizeof(log_name),"/tmp/supplicant_reconf_%d.log", reconf_count);
            }

            memset(buffer, 0, sizeof(buffer));
            snprintf(buffer, sizeof(buffer),"cp %s %s 1>/dev/null 2>/dev/null", get_wpas_conf_file(), conf_name);
            system(buffer);

            snprintf(buffer, sizeof(buffer),"cp %s %s 1>/dev/null 2>/dev/null", WPAS_LOG_FILE, log_name);
            system(buffer);

            http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, WPAS_UPLOAD_API, conf_name);
            sleep(1);
            http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT, WPAS_UPLOAD_API, log_name);

            snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", conf_name);
            system(buffer);
            snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", log_name);
            system(buffer);

            /* The supplicant appends to the log file, remove it after the upload
             * so that the next section of the test case starts with a new log
             * instead of repeating the uploaded one. */
            snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", WPAS_LOG_FILE);
            system(buffer);
        } else {
            indigo_logger(LOG_LEVEL_ERROR, "Can't get tool IP address");
        }
    }
    /* reset additional_tp_id */
    additional_tp_id = 0;

    len = reset_interface_ip(get_wireless_interface());
    if (len) {
        indigo_logger(LOG_LEVEL_DEBUG, "Failed to free IP address");
    }
    sleep(1);

    len = pipe_command(buffer, sizeof(buffer), "/bin/pidof", parameter);
    if (len) {
        message = TLV_VALUE_WPA_S_STOP_NOT_OK;
    } else {
        message = TLV_VALUE_WPA_S_STOP_OK;
    }

    if (reset == RESET_TYPE_TEARDOWN) {
        close_tc_app_log();
    }

    if (delete_sta_if) {
        delete_sta_interface();
        delete_sta_if = 0;
    }

    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, len == 0 ? TLV_VALUE_STATUS_OK : TLV_VALUE_STATUS_NOT_OK);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
   
    return 0;
}

#ifdef _RESERVED_
/* The function is reserved for the defeault wpas config */
#define WPAS_DEFAULT_CONFIG_SSID                    "QuickTrack"
#define WPAS_DEFAULT_CONFIG_WPA_KEY_MGMT            "WPA-PSK"
#define WPAS_DEFAULT_CONFIG_PROTO                   "RSN"
#define HOSTAPD_DEFAULT_CONFIG_RSN_PAIRWISE         "CCMP"
#define WPAS_DEFAULT_CONFIG_WPA_PASSPHRASE          "12345678"

static void append_wpas_network_default_config(struct packet_wrapper *wrapper) {
    if (find_wrapper_tlv_by_id(wrapper, TLV_SSID) == NULL) {
        add_wrapper_tlv(wrapper, TLV_SSID, strlen(WPAS_DEFAULT_CONFIG_SSID), WPAS_DEFAULT_CONFIG_SSID);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_WPA_KEY_MGMT) == NULL) {
        add_wrapper_tlv(wrapper, TLV_WPA_KEY_MGMT, strlen(WPAS_DEFAULT_CONFIG_WPA_KEY_MGMT), WPAS_DEFAULT_CONFIG_WPA_KEY_MGMT);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_PROTO) == NULL) {
        add_wrapper_tlv(wrapper, TLV_PROTO, strlen(WPAS_DEFAULT_CONFIG_PROTO), WPAS_DEFAULT_CONFIG_PROTO);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_RSN_PAIRWISE) == NULL) {
        add_wrapper_tlv(wrapper, TLV_RSN_PAIRWISE, strlen(HOSTAPD_DEFAULT_CONFIG_RSN_PAIRWISE), HOSTAPD_DEFAULT_CONFIG_RSN_PAIRWISE);
    }
    if (find_wrapper_tlv_by_id(wrapper, TLV_WPA_PASSPHRASE) == NULL) {
        add_wrapper_tlv(wrapper, TLV_WPA_PASSPHRASE, strlen(WPAS_DEFAULT_CONFIG_WPA_PASSPHRASE), WPAS_DEFAULT_CONFIG_WPA_PASSPHRASE);
    }
}
#endif /* _RESERVED_ */

static int generate_wpas_config(char *buffer, int buffer_size, struct packet_wrapper *wrapper) {
    int i, j;
    char value[S_BUFFER_LEN], cfg_item[2*S_BUFFER_LEN];
    int ieee80211w_configured = 0;
    int transition_mode_enabled = 0;
    int owe_configured = 0;
    int suiteb_configured = 0;
    int sae_only = 0;
    char port[16];
    struct tlv_hdr *tlv = NULL;

    struct tlv_to_config_name* cfg = NULL;

    tlv = find_wrapper_tlv_by_id(wrapper, TLV_CONTROL_INTERFACE);
    if (tlv) {
        memset(value, 0, sizeof(value));
        memcpy(value, tlv->value, tlv->len);
        set_wpas_ctrl_path(value);
    } else {
        return 0;
    }

    sprintf(buffer, "ap_scan=1\npmf=1\nbss_max_count=%d\n", MAX_SCAN_ENTRY);

    for (i = 0; i < wrapper->tlv_num; i++) {
        cfg = find_wpas_global_config_name(wrapper->tlv[i]->id);
        if (cfg) {
            memset(value, 0, sizeof(value));
            memcpy(value, wrapper->tlv[i]->value, wrapper->tlv[i]->len);
            sprintf(cfg_item, "%s=%s\n", cfg->config_name, value);
            strcat(buffer, cfg_item);
        }
    }
    strcat(buffer, "network={\n");

#ifdef _RESERVED_
    /* The function is reserved for the defeault wpas config */
    append_wpas_network_default_config(wrapper);
#endif /* _RESERVED_ */

    //printf("wrapper->tlv_num %d\n", wrapper->tlv_num);
    for (i = 0; i < wrapper->tlv_num; i++) {
        cfg = find_tlv_config(wrapper->tlv[i]->id);
        //printf("id %d cfg->config_name %s\n", wrapper->tlv[i]->id, cfg->config_name);
        if (cfg && find_wpas_global_config_name(wrapper->tlv[i]->id) == NULL) {
            memset(value, 0, sizeof(value));
            memcpy(value, wrapper->tlv[i]->value, wrapper->tlv[i]->len);

            if ((wrapper->tlv[i]->id == TLV_IEEE80211_W) || (wrapper->tlv[i]->id == TLV_STA_IEEE80211_W)) {
                ieee80211w_configured = 1;
            }

            if (wrapper->tlv[i]->id == TLV_KEY_MGMT) {
                if (strstr(value, "WPA-PSK") && strstr(value, "SAE")) {
                    transition_mode_enabled = 1;
                }
                if (!strstr(value, "WPA-PSK") && strstr(value, "SAE")) {
                    sae_only = 1;
                }
                if (strstr(value, "OWE")) {
                    owe_configured = 1;
                }
                if (strstr(value, "WPA-EAP-SUITE-B-192")) {
                    suiteb_configured = 1;
                }
            }

            if (cfg->quoted) {
                sprintf(cfg_item, "%s=\"%s\"\n", cfg->config_name, value);
                strcat(buffer, cfg_item);
            } else {
                sprintf(cfg_item, "%s=%s\n", cfg->config_name, value);
                strcat(buffer, cfg_item);
            }
        }        
    }

    if (ieee80211w_configured == 0) {
        if (transition_mode_enabled) {
            strcat(buffer, "ieee80211w=1\n");
        } else if (sae_only) {
            strcat(buffer, "ieee80211w=2\n");
        } else if (owe_configured) {
            strcat(buffer, "ieee80211w=2\n");
        } else if (suiteb_configured) {
            strcat(buffer, "ieee80211w=2\n");
        }
    }

    /* TODO: merge another file */
    /* python source code:
        if merge_config_file:
        appended_supplicant_conf_str = ""
        existing_conf = StaCommandHelper.get_existing_supplicant_conf()
        wpa_supplicant_dict = StaCommandHelper.__convert_config_str_to_dict(config = wps_config)
        for each_key in existing_conf:
            if each_key not in wpa_supplicant_dict:
                wpa_supplicant_dict[each_key] = existing_conf[each_key]

        for each_supplicant_conf in wpa_supplicant_dict:
            appended_supplicant_conf_str += each_supplicant_conf + "=" + wpa_supplicant_dict[each_supplicant_conf] + "\n"
        wps_config = appended_supplicant_conf_str.rstrip()
    */

    strcat(buffer, "}\n");

    return strlen(buffer);
}

static int configure_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int len;
    char buffer[L_BUFFER_LEN];
    struct tlv_hdr *tlv;
    char *message = "Test Platform configured as STA : Configuration file created";

    memset(buffer, 0, sizeof(buffer));
    len = generate_wpas_config(buffer, sizeof(buffer), req);
    if (len) {
        write_file(get_wpas_conf_file(), buffer, len);
    }

    /* Apply in this API as some settings are via wpas conf */
    /* There is potential problem as not every test case uses this API */
    /* We can enhance this if we need to support the second STA platform */
    /* platform dependent commands */
    set_channel_width();
    set_phy_mode();

    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, len > 0 ? TLV_VALUE_STATUS_OK : TLV_VALUE_STATUS_NOT_OK);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int associate_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    char *message = TLV_VALUE_WPA_S_START_UP_NOT_OK;
    char buffer[256], log_level[TLV_VALUE_SIZE];
    int len, status = TLV_VALUE_STATUS_NOT_OK;
    struct tlv_hdr *tlv = NULL;

    /* TLV: DEBUG_LEVEL */
    tlv = find_wrapper_tlv_by_id(req, TLV_DEBUG_LEVEL);
    memset(log_level, 0, sizeof(log_level));
    if (tlv) {
        memcpy(log_level, tlv->value, tlv->len);
    }

    if (strlen(log_level)) {
        set_wpas_debug_level(get_debug_level(atoi(log_level)));
    }

#ifdef _OPENWRT_
#else
    system("rfkill unblock wlan");
    sleep(1);
#endif

    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", get_wpas_exec_file());
    system(buffer);
    sleep(3);

    /* Start WPA supplicant */
    memset(buffer, 0 ,sizeof(buffer));
    sprintf(buffer, "%s -B -t -c %s %s -i %s -f %s",
        get_wpas_full_exec_path(), 
        get_wpas_conf_file(),
        get_wpas_debug_arguments(),
        get_wireless_interface(),
        WPAS_LOG_FILE);
    indigo_logger(LOG_LEVEL_DEBUG, "%s", buffer);
    len = system(buffer);

    message = TLV_VALUE_WPA_S_START_UP_OK;
    status = TLV_VALUE_STATUS_OK;

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    return 0;
}

static int start_up_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    struct wpa_ctrl *w = NULL;
    char *message = TLV_VALUE_WPA_S_START_UP_NOT_OK;
    char buffer[BUFFER_LEN], response[1024], log_level[TLV_VALUE_SIZE], value[TLV_VALUE_SIZE];
    char ssid[S_BUFFER_LEN], cfg_item[2*S_BUFFER_LEN];
    int len, status = TLV_VALUE_STATUS_NOT_OK, i, ssid_len;
    size_t resp_len;
    char *parameter[] = {"pidof", get_wpas_exec_file(), NULL};
    struct tlv_hdr *tlv = NULL;
    struct tlv_to_config_name* cfg = NULL;
    int perform_wps_ie_frag = 0;
#ifdef _OPENWRT_
#else
    system("rfkill unblock wlan");
    sleep(1);
#endif

    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", get_wpas_exec_file());
    system(buffer);
    sleep(3);

    tlv = find_wrapper_tlv_by_id(req, TLV_SSID);
    memset(ssid, 0, sizeof(ssid));
    if (tlv) {
        memset(value, 0, sizeof(value));
        memcpy(value, tlv->value, tlv->len);
        ssid_len = sprintf(ssid, "network={\nssid=\"%s\"\nscan_ssid=1\nkey_mgmt=NONE\n}\n", value);
    }

    tlv = find_wrapper_tlv_by_id(req, TLV_CONTROL_INTERFACE);
    if (tlv) {
        memset(buffer, 0, sizeof(buffer));
        memset(value, 0, sizeof(value));
        memcpy(value, tlv->value, tlv->len);
        set_wpas_ctrl_path(value);
        sprintf(buffer, "ap_scan=1\nbss_max_count=%d\n", MAX_SCAN_ENTRY);

        tlv = find_wrapper_tlv_by_id(req, TLV_STA_IEEE80211_W);
        if (tlv) {
            memset(value, 0, sizeof(value));
            memcpy(value, tlv->value, tlv->len);
            sprintf(cfg_item, "pmf=%s\n", value);
            strcat(buffer, cfg_item);
        }

        for (i = 0; i < req->tlv_num; i++) {
            cfg = find_wpas_global_config_name(req->tlv[i]->id);
            if (cfg) {
                memset(value, 0, sizeof(value));
                memcpy(value, req->tlv[i]->value, req->tlv[i]->len);
                sprintf(cfg_item, "%s=%s\n", cfg->config_name, value);
                strcat(buffer, cfg_item);
            }
        }

        /* wps settings */
        tlv = find_wrapper_tlv_by_id(req, TLV_PERFORM_WPS_IE_FRAG);
        if (tlv) {
            perform_wps_ie_frag = 1;
        }

        /* wps settings */
        tlv = find_wrapper_tlv_by_id(req, TLV_WPS_ENABLE);
        if (tlv) {
            int j;
            wps_setting *s = NULL;

            memset(value, 0, sizeof(value));
            memcpy(value, tlv->value, tlv->len);

            /* To get STA wps vendor info */
            if (perform_wps_ie_frag == 1)
                s = get_vendor_wps_settings_for_ie_frag_test(WPS_STA);
            else
                s = get_vendor_wps_settings(WPS_STA);
            if (!s) {
                indigo_logger(LOG_LEVEL_ERROR, "Failed to get AP WPS settings.");
            } else if (atoi(value) == WPS_ENABLE_NORMAL) {
                for (j = 0; j < STA_SETTING_NUM; j++) {
                    memset(cfg_item, 0, sizeof(cfg_item));
                    sprintf(cfg_item, "%s=%s\n", s[j].wkey, s[j].value);
                    strcat(buffer, cfg_item);
                }
                indigo_logger(LOG_LEVEL_INFO, "STA Configure WPS");
            } else {
                indigo_logger(LOG_LEVEL_ERROR, "Invalid WPS TLV value: %d (TLV ID 0x%04x)", atoi(value), tlv->id);
            }
        }

        if (ssid_len) {
            strcat(buffer, ssid);
        }
        len = strlen(buffer);

        if (len) {
            write_file(get_wpas_conf_file(), buffer, len);
        }
    } else {
        return 0;
    }

    /* TLV: DEBUG_LEVEL */
    tlv = find_wrapper_tlv_by_id(req, TLV_DEBUG_LEVEL);
    memset(log_level, 0, sizeof(log_level));
    if (tlv) {
        memcpy(log_level, tlv->value, tlv->len);
    }

    if (strlen(log_level)) {
        set_wpas_debug_level(get_debug_level(atoi(log_level)));
    }

    /* Start WPA supplicant */
    memset(buffer, 0 ,sizeof(buffer));
    sprintf(buffer, "%s -B -t -c %s %s -i %s -f %s",
        get_wpas_full_exec_path(),
        get_wpas_conf_file(),
        get_wpas_debug_arguments(),
        get_wireless_interface(),
        WPAS_LOG_FILE);
    len = system(buffer);
    sleep(2);

    len = pipe_command(buffer, sizeof(buffer), "/bin/pidof", parameter);
    if (len) {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_WPA_S_START_UP_OK;
    } else {
        status = TLV_VALUE_STATUS_NOT_OK;
        message = TLV_VALUE_WPA_S_START_UP_NOT_OK;
    }

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    if (w) {
        wpa_ctrl_close(w);
    }
    return 0;
}

static int set_sta_phy_mode_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    char buffer[BUFFER_LEN];
    char param_value[256];
    struct tlv_hdr *tlv = NULL;

    /* TLV: TLV_PHYMODE */
    memset(param_value, 0, sizeof(param_value));
    tlv = find_wrapper_tlv_by_id(req, TLV_PHYMODE);
    if (tlv) {
        memcpy(param_value, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_ERROR, "PHY mode value: %s", param_value);
    } else {
        goto done;
    }

    sta_hw_config.phymode_isset = true;

    if (strcmp(param_value, "auto") == 0) {
        if (sta_hw_config.phymode != PHYMODE_AUTO) {
            sta_hw_config.phymode = PHYMODE_AUTO;
            set_phy_mode();
        } else {
            sta_hw_config.phymode_isset = false;
        }
    } else if (strcmp(param_value, "11bgn") == 0) {
        sta_hw_config.phymode = PHYMODE_11BGN;
    } else if (strcmp(param_value, "11bg") == 0) {
        sta_hw_config.phymode = PHYMODE_11BG;
    } else if (strcmp(param_value, "11b") == 0) {
        /* not supported */
        sta_hw_config.phymode = PHYMODE_11B;
    } else if (strcmp(param_value, "11a") == 0) {
        sta_hw_config.phymode = PHYMODE_11A;
    } else if (strcmp(param_value, "11na") == 0) {
        sta_hw_config.phymode = PHYMODE_11NA;
    } else if (strcmp(param_value, "11ac") == 0) {
        sta_hw_config.phymode = PHYMODE_11AC;
        /* No wpa_supplicant config, direcly apply */
        set_phy_mode();
    } else if (strcmp(param_value, "11axg") == 0) {
        sta_hw_config.phymode = PHYMODE_11AXG;
        set_phy_mode();
    } else if (strcmp(param_value, "11axa") == 0) {
        sta_hw_config.phymode = PHYMODE_11AXA;
        set_phy_mode();
    } else if (strcmp(param_value, "11ax") == 0) {
        sta_hw_config.phymode = PHYMODE_11AX;
        /* No wpa_supplicant config, direcly apply */
        set_phy_mode();
    } else if (strcmp(param_value, "11be") == 0) {
        sta_hw_config.phymode = PHYMODE_11BE;
        set_phy_mode();
    } else {
        goto done;
    }

    /* Check response */
    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;
done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int write_debugfs_param(const char *debugfs_path, const char *value) {
    FILE *fp;

    if (access(debugfs_path, F_OK) != 0) {
        indigo_logger(LOG_LEVEL_ERROR,
            "debugfs path not found: %s (modified driver not installed?)", debugfs_path);
        return -1;
    }

    indigo_logger(LOG_LEVEL_INFO, "Writing '%s' to %s", value, debugfs_path);

    fp = fopen(debugfs_path, "w");
    if (!fp) {
        indigo_logger(LOG_LEVEL_ERROR,
            "Failed to open %s for writing: %s", debugfs_path, strerror(errno));
        return -2;
    }

    if (fprintf(fp, "%s", value) < 0) {
        indigo_logger(LOG_LEVEL_ERROR,
            "Failed to write to %s: %s", debugfs_path, strerror(errno));
        fclose(fp);
        return -3;
    }

    if (fclose(fp) != 0) {
        indigo_logger(LOG_LEVEL_ERROR,
            "Kernel rejected write to %s: %s", debugfs_path, strerror(errno));
        return -4;
    }

    return 0;
}


static int get_ieee80211_phy_name(char *phy, size_t phy_len) {
    char path[256];
    FILE *fp;

    snprintf(path, sizeof(path), "/sys/class/net/%s/phy80211/name",
             get_wireless_interface());
    fp = fopen(path, "r");
    if (!fp)
        return -1;
    if (!fgets(phy, phy_len, fp)) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    phy[strcspn(phy, "\n")] = '\0';   /* strip trailing newline */
    return 0;
}

static int set_sta_driver_param_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    char param_value[256];
    char err_msg[576];   /* fits "...%s (value: %s)" with two 256-byte args */
    struct tlv_hdr *tlv = NULL;
    char phy[32];
    char debugfs_path[256];

    struct {
        unsigned short tlv_id;
        const char *leaf;
    } param_map[] = {
        { TLV_EHT_CAP_FUZZ_ENABLE,   "eht_cap_fuzz_enable" },
        { TLV_EHT_MAC_CAP_FUZZ_MASK, "eht_mac_cap_fuzz_mask" },
        { TLV_EHT_PHY_CAP_FUZZ_MASK, "eht_phy_cap_fuzz_mask" },
        { TLV_DISABLE_EML_CAPA,      "disable_eml_capa" },
        { TLV_ML_ELEM_FUZZ_ENABLE,   "ml_elem_fuzz_enable" },
        { TLV_PER_STA_PROFILE_FUZZ_PAD, "per_sta_profile_fuzz_pad" },
        { TLV_CAPAB_INFO_FUZZ_MASK,  "capab_info_fuzz_mask" },
        { TLV_HE_MAC_CAP_FUZZ_MASK,  "he_mac_cap_fuzz_mask" },
        { TLV_HE_PHY_CAP_FUZZ_MASK,  "he_phy_cap_fuzz_mask" },
        { TLV_HE_CAP_FUZZ_ENABLE,    "he_cap_fuzz_enable" },
        { TLV_ML_CTRL_FUZZ_MASK,     "ml_ctrl_fuzz_mask" },
        { TLV_EML_CAP_FUZZ_MASK,     "eml_cap_fuzz_mask" },
        { TLV_MLD_CAPA_OPS_FUZZ_MASK, "mld_capa_ops_fuzz_mask" },
        { TLV_STA_CTRL_FUZZ_MASK,     "sta_ctrl_fuzz_mask" },
        { TLV_REG_CONN_RES_BITS,      "reg_conn_res_bits" },
        { TLV_ML_PRES_BM_EXTEND,      "ml_pres_bm_extend" },
        { TLV_EXT_MLD_CAPA_OPS_FUZZ_MASK, "ext_mld_capa_ops_fuzz_mask" },
        { TLV_ASSOC_REQ_TARGET_LEN,   "assoc_req_target_len" },
    };
    int i;

    if (get_ieee80211_phy_name(phy, sizeof(phy)) != 0) {
        snprintf(err_msg, sizeof(err_msg),
                 "Failed to resolve ieee80211 phy for %s", get_wireless_interface());
        message = err_msg;
        goto done;
    }

    for (i = 0; i < (int)(sizeof(param_map) / sizeof(param_map[0])); i++) {
        memset(param_value, 0, sizeof(param_value));
        tlv = find_wrapper_tlv_by_id(req, param_map[i].tlv_id);
        if (tlv) {
            memcpy(param_value, tlv->value, tlv->len);
            snprintf(debugfs_path, sizeof(debugfs_path),
                     "/sys/kernel/debug/ieee80211/%s/%s", phy, param_map[i].leaf);
            int ret = write_debugfs_param(debugfs_path, param_value);
            if (ret != 0) {
                status = TLV_VALUE_STATUS_NOT_OK;
                if (ret == -1) {
                    snprintf(err_msg, sizeof(err_msg), "debugfs path not found: %s, modified driver not installed", debugfs_path);
                } else {
                    snprintf(err_msg, sizeof(err_msg), "debugfs write failed for %s (value: %s)", debugfs_path, param_value);
                }
                message = err_msg;
                goto done;
            }
            status = TLV_VALUE_STATUS_OK;
            message = TLV_VALUE_OK;
        }
    }

    /* Check response */
    if (status != TLV_VALUE_STATUS_OK) {
        indigo_logger(LOG_LEVEL_ERROR, "No recognized Driver Param TLVs found in request.");
    }

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int set_sta_channel_width_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    char buffer[BUFFER_LEN];
    char param_value[256];
    struct tlv_hdr *tlv = NULL;

    /* TLV: TLV_CHANNEL_WIDTH */
    memset(param_value, 0, sizeof(param_value));
    tlv = find_wrapper_tlv_by_id(req, TLV_CHANNEL_WIDTH);
    if (tlv) {
        memcpy(param_value, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_ERROR, "channel width value: %s", param_value);
    } else {
        goto done;
    }

    sta_hw_config.chwidth_isset = true;

    if (strcmp(param_value, "auto") == 0) {
        if (sta_hw_config.chwidth != CHWIDTH_AUTO) {
            sta_hw_config.chwidth = CHWIDTH_AUTO;
            set_channel_width();
        } else { // Already in auto mode
            sta_hw_config.chwidth_isset = false;
        }
    } else if (strcmp(param_value, "20") == 0) {
        sta_hw_config.chwidth = CHWIDTH_20;
    } else if (strcmp(param_value, "40") == 0) {
        sta_hw_config.chwidth = CHWIDTH_40;
    } else if (strcmp(param_value, "80") == 0) {
        sta_hw_config.chwidth = CHWIDTH_80;
    } else if (strcmp(param_value, "160") == 0) {
        sta_hw_config.chwidth = CHWIDTH_160;
    } else if (strcmp(param_value, "80plus80") == 0) {
        sta_hw_config.chwidth = CHWIDTH_80PLUS80;
    } else {
        goto done;
    }

    /* Check response */
    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;
done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int set_sta_power_save_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_POWER_SAVE_NOT_OK;
    char buffer[BUFFER_LEN];
    char param_value[256], conf[8], result[8];
    struct tlv_hdr *tlv = NULL;
    FILE *fp;
    char *iface = 0;

    /* TLV: TLV_STA_POWER_SAVE */
    memset(param_value, 0, sizeof(param_value));
    tlv = find_wrapper_tlv_by_id(req, TLV_STA_POWER_SAVE);
    if (tlv) {
        memcpy(param_value, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_DEBUG, "power save value: %s", param_value);
    } else {
        goto done;
    }

    /* Assemble wpa_supplicant command */
    memset(buffer, 0, sizeof(buffer));
    sprintf(conf, "%s", !strcmp(param_value, "False") ? "off" : "on");
    iface = get_wireless_interface();
    sprintf(buffer, "iw dev %s set power_save %s && iw dev %s get power_save", 
            iface, (char *)&conf, iface);
    indigo_logger(LOG_LEVEL_DEBUG, "cmd: %s", buffer);
    system(buffer);

    fp = popen(buffer, "r");
    if (fp == NULL)
        goto done;

    /* Power save output format: Power save: on */
    fscanf(fp, "%*s %*s %s", (char *)&result);
    pclose(fp);
    indigo_logger(LOG_LEVEL_DEBUG, "power save config: %s, result: %s", conf, result);

    /* Check response */
    if (!strcmp(conf, result)) {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_POWER_SAVE_OK;
    }

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int start_up_p2p_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    char *message = TLV_VALUE_WPA_S_START_UP_NOT_OK;
    char buffer[S_BUFFER_LEN], response[1024], log_level[TLV_VALUE_SIZE], value[TLV_VALUE_SIZE];
    int len, status = TLV_VALUE_STATUS_NOT_OK, i;
    size_t resp_len;
    char *parameter[] = {"pidof", get_wpas_exec_file(), NULL};
    struct tlv_hdr *tlv = NULL;
    char if_name[32];

#ifdef _OPENWRT_
#else
    system("rfkill unblock wlan");
    sleep(1);
#endif

    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", get_wpas_exec_file());
    system(buffer);
    sleep(3);

    tlv = find_wrapper_tlv_by_id(req, TLV_AP_STA_COEXIST);
    if (tlv) {
        create_sta_interface();
        snprintf(if_name, sizeof(if_name), "%s_sta", get_wireless_interface());
        delete_sta_if = 1;
    } else {
        snprintf(if_name, sizeof(if_name), "%s", get_wireless_interface());
    }

    tlv = find_wrapper_tlv_by_id(req, TLV_CONTROL_INTERFACE);
    if (tlv) {
        memset(buffer, 0, sizeof(buffer));
        memset(value, 0, sizeof(value));
        memcpy(value, tlv->value, tlv->len);
        set_wpas_ctrl_path(value);
        sprintf(buffer, "ctrl_interface=%s\n", value);

        /* Add Device name and Device type */
        strcat(buffer, "device_name=WFA P2P Device\n");
        strcat(buffer, "device_type=1-0050F204-1\n");
        /* Add config methods */
        strcat(buffer, "config_methods=keypad display push_button\n");
        len = strlen(buffer);

        if (len) {
            write_file(get_wpas_conf_file(), buffer, len);
        }
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "No remote UDP port in TP");
    }

    /* TLV: DEBUG_LEVEL */
    tlv = find_wrapper_tlv_by_id(req, TLV_DEBUG_LEVEL);
    memset(log_level, 0, sizeof(log_level));
    if (tlv) {
        memcpy(log_level, tlv->value, tlv->len);
    }

    if (strlen(log_level)) {
        set_wpas_debug_level(get_debug_level(atoi(log_level)));
    }

    /* Start WPA supplicant */
    memset(buffer, 0 ,sizeof(buffer));
    sprintf(buffer, "%s -B -t -c %s %s -i %s -f %s",
        get_wpas_full_exec_path(),
        get_wpas_conf_file(),
        get_wpas_debug_arguments(),
        if_name,
        WPAS_LOG_FILE);
    len = system(buffer);
    sleep(2);

    len = pipe_command(buffer, sizeof(buffer), "/bin/pidof", parameter);
    if (len) {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_WPA_S_START_UP_OK;
    } else {
        status = TLV_VALUE_STATUS_NOT_OK;
        message = TLV_VALUE_WPA_S_START_UP_NOT_OK;
    }

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    return 0;
}


static void start_dhcp(struct packet_wrapper *req, char *if_name) {
    char buffer[S_BUFFER_LEN];
    char ip_addr[32];
    struct tlv_hdr *tlv = NULL;

    memset(ip_addr, 0, sizeof(ip_addr));
    tlv = find_wrapper_tlv_by_id(req, TLV_STATIC_IP);
    if (tlv) { /* DHCP Server */
        memcpy(ip_addr, tlv->value, tlv->len);
        if (!strcmp("0.0.0.0", ip_addr)) {
            snprintf(ip_addr, sizeof(ip_addr), DHCP_SERVER_IP);
        }
        snprintf(buffer, sizeof(buffer), "%s/24", ip_addr);
        set_interface_ip(if_name, buffer);
        start_dhcp_server(if_name, ip_addr);
    } else { /* DHCP Client */
        start_dhcp_client(if_name);
    }
}

static int start_dhcp_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_START_DHCP_NOT_OK;
    char role[8], pool_start[32], pool_end[32];
    struct tlv_hdr *tlv = NULL, *tlv_pool_start = NULL, *tlv_pool_end = NULL;
    char if_name[32];

    memset(role, 0, sizeof(role));
    memset(if_name, 0, sizeof(if_name));
    tlv = find_wrapper_tlv_by_id(req, TLV_ROLE);
    if (tlv) {
        memcpy(role, tlv->value, tlv->len);
    } else {
        indigo_logger(LOG_LEVEL_INFO, "Missed TLV_ROLE, Use default wireless IF");
    }

    tlv_pool_start = find_wrapper_tlv_by_id(req, TLV_DHCP_POOL_START);
    tlv_pool_end = find_wrapper_tlv_by_id(req, TLV_DHCP_POOL_END);

    if (atoi(role) == DUT_TYPE_P2PUT) {
        /* P2P test platform */
        get_p2p_group_if(if_name, sizeof(if_name));
        start_dhcp(req, if_name);
    } else if (!tlv_pool_start && !tlv_pool_end) {
        /* No pool requested: plain DHCP client (if no TLV_STATIC_IP) on the wireless interface */
        snprintf(if_name, sizeof(if_name), "%s", get_wireless_interface());
        start_dhcp(req, if_name);
    } else {
        /* AP test platform pool server (Role type: STAUT) */
        snprintf(if_name, sizeof(if_name), "%s", get_wireless_interface());

        if (!tlv_pool_start || !tlv_pool_end) {
            indigo_logger(LOG_LEVEL_ERROR,
                "START_DHCP requires specified ip pool");
            message = TLV_VALUE_START_DHCP_NOT_OK;
            goto response;
        }
        memset(pool_start, 0, sizeof(pool_start));
        memset(pool_end, 0, sizeof(pool_end));
        memcpy(pool_start, tlv_pool_start->value, tlv_pool_start->len);
        memcpy(pool_end, tlv_pool_end->value, tlv_pool_end->len);
        /* The wireless interface IP was assigned when the AP started,
         * so it just needs to start dhcp server here */
        start_dhcp_server_pool(if_name, pool_start, pool_end);
    }

    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;

response:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int stop_dhcp_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    char role[8];
    struct tlv_hdr *tlv = NULL;
    char if_name[32];

    memset(role, 0, sizeof(role));
    memset(if_name, 0, sizeof(if_name));
    tlv = find_wrapper_tlv_by_id(req, TLV_ROLE);
    if (tlv) {
        memcpy(role, tlv->value, tlv->len);
    }

    if (atoi(role) == DUT_TYPE_P2PUT) {
        /* P2P test platform */
        if (get_p2p_group_if(if_name, sizeof(if_name)))
            reset_interface_ip(if_name);
    } else if (find_wrapper_tlv_by_id(req, TLV_DHCP_POOL_START)) {
        /* AP test platform pool server: stop dhcpd only. The wireless interface
         * keeps its configured IP; the teardown reset releases it. */
        stop_dhcp_server();
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_OK;
        goto response;
    } else {
        snprintf(if_name, sizeof(if_name), "%s", get_wireless_interface());
        reset_interface_ip(if_name);
    }

    /* TLV: TLV_STATIC_IP */
    tlv = find_wrapper_tlv_by_id(req, TLV_STATIC_IP);
    if (tlv) { /* DHCP Server */
        stop_dhcp_server();
    } else { /* DHCP Client */
        stop_dhcp_client();
    }

    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;

response:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

struct _cfg_cred {
    char *key;
    char *tok;
    char val[S_BUFFER_LEN];
    unsigned short tid;
};

static int get_wsc_cred_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    char *pos = NULL, *data = NULL, value[16];
    int i, len, ret = -1, count = 0, role = 0;
    struct tlv_hdr *tlv = NULL;
    struct _cfg_cred *p_cfg = NULL;

    memset(value, 0, sizeof(value));
    tlv = find_wrapper_tlv_by_id(req, TLV_ROLE);
    if (tlv) {
            memcpy(value, tlv->value, tlv->len);
            role = atoi(value);
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "Missed TLV: TLV_ROLE");
        goto done;
    }

    if (role == DUT_TYPE_APUT) {
        // Test Platform: STA
        struct _cfg_cred cfg_creds[] = {
            {"ssid", "ssid=", {0}, TLV_WSC_SSID},
            {"psk", "psk=", {0}, TLV_WSC_WPA_PASSPHRASE},
            {"key_mgmt", "key_mgmt=", {0}, TLV_WSC_WPA_KEY_MGMT}
        };
        count = sizeof(cfg_creds)/sizeof(struct _cfg_cred);
        p_cfg = cfg_creds;
        data = read_file(get_wpas_conf_file());
        if (!data) {
            indigo_logger(LOG_LEVEL_ERROR, "Fail to read file: %s", get_wpas_conf_file());
            goto done;
        }
    } else if (role == DUT_TYPE_STAUT) {
        // Test Platform: AP
        struct _cfg_cred cfg_creds[] = {
            {"ssid", "ssid=", {0}, TLV_WSC_SSID},
            {"wpa_passphrase", "wpa_passphrase=", {0}, TLV_WSC_WPA_PASSPHRASE},
            {"wpa_key_mgmt", "wpa_key_mgmt=", {0}, TLV_WSC_WPA_KEY_MGMT}
        };
        count = sizeof(cfg_creds)/sizeof(struct _cfg_cred);
        p_cfg = cfg_creds;
        tlv = find_wrapper_tlv_by_id(req, TLV_BSS_IDENTIFIER);
        struct interface_info *wlan = NULL;
        if (tlv) {
            /* mbss: TBD */
        } else {
            /* single wlan  */
            wlan = get_first_configured_wireless_interface_info();
        }
        if (!wlan)
            goto done;
        data = read_file(wlan->hapd_conf_file);
        if (!data) {
            indigo_logger(LOG_LEVEL_ERROR, "Fail to read file: %s", wlan->hapd_conf_file);
            goto done;
        }
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "Invalid value in TLV_ROLE");
        goto done;
    }

    for (i = 0; i < count; i++) {
        pos = strstr(data, p_cfg[i].tok);
        if (pos) {
            pos += strlen(p_cfg[i].tok);
            if (*pos == '"') {
                /* Handle with the format aaaaa="xxxxxxxx" */
                pos++;
                len = strchr(pos, '"') - pos;
            } else {
                /* Handle with the format bbbbb=yyyyyyyy */
                len = strchr(pos, '\n') - pos;
            }
            memcpy(p_cfg[i].val, pos, len);
            indigo_logger(LOG_LEVEL_INFO, "Get %s: %s\n", p_cfg[i].key, p_cfg[i].val);
        } else {
            indigo_logger(LOG_LEVEL_INFO, "Cannot find the setting: %s\n", p_cfg[i].key);
            //goto done;
        }
    }
    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;

done:
    if (data)
        free(data);
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    if (status == TLV_VALUE_STATUS_OK) {
        for (i = 0; i < count; i++) {
            fill_wrapper_tlv_bytes(resp, p_cfg[i].tid, strlen(p_cfg[i].val), p_cfg[i].val);
        }
    }
    return 0;
}


static int send_sta_icon_req_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int len, status = TLV_VALUE_STATUS_NOT_OK, i;
    char *message = TLV_VALUE_NOT_OK;
    char buffer[1024];
    char response[1024];
    char bssid[256];
    char icon_file[256], icon_checksum[64];
    struct tlv_hdr *tlv = NULL;
    struct wpa_ctrl *w = NULL;
    size_t resp_len;
    FILE *fp;

    /* Open wpa_supplicant UDS socket */
    w = wpa_ctrl_open(get_wpas_ctrl_path());
    if (!w) {
        indigo_logger(LOG_LEVEL_ERROR, "Failed to connect to wpa_supplicant");
        status = TLV_VALUE_STATUS_NOT_OK;
        message = TLV_VALUE_WPA_S_CTRL_NOT_OK;
        goto done;
    }

    /* TLV: BSSID */
    tlv = find_wrapper_tlv_by_id(req, TLV_BSSID);
    if (tlv) {
        memset(bssid, 0, sizeof(bssid));
        memcpy(bssid, tlv->value, tlv->len);
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "missing BSSID configuration");
        goto done;
    }

    /* TLV: ICON_FILE */
    tlv = find_wrapper_tlv_by_id(req, TLV_ICON_FILE);
    if (tlv) {
        memset(icon_file, 0, sizeof(icon_file));
        memcpy(icon_file, tlv->value, tlv->len);
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "missing icon_file configuration");
        goto done;
    }

    memset(buffer, 0, sizeof(buffer));
    memset(response, 0, sizeof(response));

    /* remove previous downloaded temp icon file */
    snprintf(buffer, sizeof(buffer), "rm /tmp/osu-icon-*");
    system(buffer);

    /* set the default icon downloaded folder */
    snprintf(buffer, sizeof(buffer), "SET osu_dir /tmp");
    resp_len = sizeof(response) - 1;
    wpa_ctrl_request(w, buffer, strlen(buffer), response, &resp_len, NULL);

    indigo_logger(LOG_LEVEL_DEBUG, "%s -> resp: %s\n", buffer, response);
    if (strncmp(response, WPA_CTRL_OK, strlen(WPA_CTRL_OK)) != 0) {
        indigo_logger(LOG_LEVEL_ERROR, "Failed to execute the command. Response: %s", response);
        goto done;
    }

    /* send icon request */
    snprintf(buffer, sizeof(buffer), "HS20_ICON_REQUEST %s %s", bssid, icon_file);
    resp_len = sizeof(response) - 1;
    wpa_ctrl_request(w, buffer, strlen(buffer), response, &resp_len, NULL);

    indigo_logger(LOG_LEVEL_DEBUG, "%s -> resp: %s\n", buffer, response);
    if (strncmp(response, WPA_CTRL_OK, strlen(WPA_CTRL_OK)) != 0) {
        indigo_logger(LOG_LEVEL_ERROR, "Failed to execute the command. Response: %s", response);
        goto done;
    }

    sleep(5);

    /* calculate checksum of the downloaded icon file */
    sprintf(buffer, "md5sum /tmp/osu-icon-1.png");
    indigo_logger(LOG_LEVEL_DEBUG, "cmd: %s", buffer);

    fp = popen(buffer, "r");
    if (fp == NULL)
        goto done;

    fscanf(fp, "%s %*s", (char *)&icon_checksum);
    pclose(fp);

    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    if (status == TLV_VALUE_STATUS_OK) {
        fill_wrapper_tlv_bytes(resp, TLV_PASSPOINT_ICON_CHECKSUM, strlen(icon_checksum), icon_checksum);
    }

    if (w) {
        wpa_ctrl_close(w);
    }
    return 0;
}

static int set_sta_inject_start_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    int is_capture = 0, is_pmk = 0, is_psk = 0;
    char *message = TLV_VALUE_NOT_OK;
    char buffer[BUFFER_LEN];
    char psk[64], capture_file[64], pmk[S_BUFFER_LEN], *pmk_file = "/tmp/pmk.txt";
    struct tlv_hdr *tlv = NULL;
    FILE *fp;
    char mon_if[32];

    /* TLV: TLV_CAPTURE_FILE */
    tlv = find_wrapper_tlv_by_id(req, TLV_CAPTURE_FILE);
    if (tlv) {
        memset(capture_file, 0, sizeof(capture_file));
        memcpy(capture_file, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_DEBUG, "capture file: %s", capture_file);
    } else {
        goto done;
    }

    /* TLV: TLV_PSK */
    tlv = find_wrapper_tlv_by_id(req, TLV_PSK);
    if (tlv) {
        memset(psk, 0, sizeof(psk));
        memcpy(psk, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_DEBUG, "PSK value: %s", psk);
        is_psk = 1;
    }

    /* TLV: TLV_PMK */
    tlv = find_wrapper_tlv_by_id(req, TLV_PMK);
    if (tlv) {
        memset(pmk, 0, sizeof(pmk));
        memcpy(pmk, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_DEBUG, "PMK value: %s", pmk);
        is_pmk = 1;

        fp = fopen(pmk_file, "w");
        if (fp == NULL) {
            indigo_logger(LOG_LEVEL_ERROR, "Failed to create %s", pmk_file);
            goto done;
        }
        fputs(pmk, fp);
        fclose(fp);
    }

    get_monitor_if(mon_if, sizeof(mon_if));
    indigo_logger(LOG_LEVEL_INFO, "monitor interface: %s", mon_if);

    /* clean the log */
    memset(buffer, 0, sizeof(buffer));
    snprintf(buffer, sizeof(buffer), "rm -rf %s >/dev/null 2>/dev/null", WLANTEST_LOG_FILE);
    system(buffer);

    /* Assemble wlantest command */
    memset(buffer, 0, sizeof(buffer));

    if (!is_pmk && !is_psk) {
        /* workaround for the test platform injection to down/up the monitor interface */
        indigo_logger(LOG_LEVEL_INFO, "restart the monitor interface: %s", mon_if);
        control_interface(mon_if, "down");
        control_interface(mon_if, "up");

        snprintf(buffer, sizeof(buffer), "%s -c -d -i %s -w /tmp/%s -L %s &", 
            WLANTEST_EXEC_FILE_DEFAULT,
            mon_if,
            capture_file,
            WLANTEST_LOG_FILE);
    } else if (is_pmk) {
        snprintf(buffer, sizeof(buffer), "%s -c -d -i %s -f %s -r /tmp/%s -L %s -A 50 &", 
            WLANTEST_EXEC_FILE_DEFAULT,
            mon_if,
            pmk_file,
            capture_file,
            WLANTEST_LOG_FILE);
    } else {
        snprintf(buffer, sizeof(buffer), "%s -c -d -i %s -p %s -r /tmp/%s -L %s -A 50 &", 
            WLANTEST_EXEC_FILE_DEFAULT,
            mon_if,
            psk,
            capture_file,
            WLANTEST_LOG_FILE);
    }

    indigo_logger(LOG_LEVEL_DEBUG, "cmd: %s", buffer);
    system(buffer);

    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int set_sta_inject_stop_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    char buffer[BUFFER_LEN];
    struct tlv_hdr *tlv = NULL;
    FILE *fp;

    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", WLANTEST_EXEC_FILE_DEFAULT);
    indigo_logger(LOG_LEVEL_DEBUG, "cmd: %s", buffer);

    fp = popen(buffer, "r");
    if (fp == NULL)
        goto done;
    else {
        status = TLV_VALUE_STATUS_OK;
        message = TLV_VALUE_OK;            
    }
    pclose(fp);

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int set_sta_inject_frame_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    char buffer[BUFFER_LEN], cmd[BUFFER_LEN];
    char param_value[256], sta_mac[32], bssid[32];
    int protection_type, packet_count;
    struct tlv_hdr *tlv = NULL;
    FILE *fp;
    char frame_str[16];
    const char *protection_str[] = {"unprotected", "protected", "incorrect"};
    enum wlan_fc_stype_mgmt frame_type;

    /* TLV: TLV_PROTECTION_TYPE */
    memset(param_value, 0, sizeof(param_value));
    tlv = find_wrapper_tlv_by_id(req, TLV_PROTECTION_TYPE);
    if (tlv) {
        memcpy(param_value, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_DEBUG, "TLV_PROTECTION_TYPE value: %s", param_value);
        protection_type = atoi(param_value);
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "missing TLV_PROTECTION_TYPE value:");
        goto done;
    }

    /* TLV: TLV_FRAME_TYPE */
    memset(param_value, 0, sizeof(param_value));
    tlv = find_wrapper_tlv_by_id(req, TLV_FRAME_TYPE);
    if (tlv) {
        memcpy(param_value, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_DEBUG, "TLV_FRAME_TYPE value: %s", param_value);
        frame_type = atoi(param_value);
        memset(frame_str, 0, sizeof(frame_str));
        if (frame_type == DISASSOC) {
            snprintf(frame_str, sizeof(frame_str), "disassoc");
        } else if (frame_type == DEAUTH) {
            snprintf(frame_str, sizeof(frame_str), "deauth");
        } else if (frame_type == ASSOC_REQ) {
            snprintf(frame_str, sizeof(frame_str), "assocreq");
        } else if (frame_type == REASSOC_REQ) {
            snprintf(frame_str, sizeof(frame_str), "reassocreq");
        } else if (frame_type == AUTH) {
            snprintf(frame_str, sizeof(frame_str), "auth");
        } else if (frame_type == ACTION) {
            tlv = find_wrapper_tlv_by_id(req, TLV_ACTION_CATEGORY);
            if (tlv) {
                memset(param_value, 0, sizeof(param_value));
                memcpy(param_value, tlv->value, tlv->len);
                indigo_logger(LOG_LEVEL_DEBUG, "TLV_ACTION_CATEGORY value: %s", param_value);
                if (atoi(param_value) == 8) {
                    snprintf(frame_str, sizeof(frame_str), "saqueryreq");
                }
            }
        } else {
            indigo_logger(LOG_LEVEL_ERROR, "TLV_FRAME_TYPE value is not supported");
            goto done;            
        }
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "missing TLV_FRAME_TYPE value:");
        goto done;
    }

    /* TLV: TLV_ADDRESS */
    memset(sta_mac, 0, sizeof(sta_mac));
    tlv = find_wrapper_tlv_by_id(req, TLV_ADDRESS);
    if (tlv) {
        memcpy(sta_mac, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_DEBUG, "TLV_ADDRESS value: %s", sta_mac);
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "missing TLV_ADDRESS value");
        goto done;
    }

    /* TLV: TLV_BSSID */
    memset(bssid, 0, sizeof(bssid));
    tlv = find_wrapper_tlv_by_id(req, TLV_BSSID);
    if (tlv) {
        memcpy(bssid, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_DEBUG, "TLV_BSSID value: %s", bssid);
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "missing TLV_BSSID value");
        goto done;
    }

    /* TLV: TLV_PACKET_COUNT */
    memset(param_value, 0, sizeof(param_value));
    tlv = find_wrapper_tlv_by_id(req, TLV_PACKET_COUNT);
    if (tlv) {
        memcpy(param_value, tlv->value, tlv->len);
        packet_count = atoi(param_value);
        indigo_logger(LOG_LEVEL_DEBUG, "TLV_PACKET_COUNT value: %d", packet_count);        
    } else {
        packet_count = 1;
    }

    /* Assemble wlantest_cli command */
    /* inject needs five arguments: frame, protection, sender, BSSID, STA/ff:ff:ff:ff:ff:ff */
    memset(cmd, 0, sizeof(cmd));
    sprintf(cmd, "%s inject %s %s sta %s %s", 
        WLANTEST_CLI_EXEC_FILE_DEFAULT,
        frame_str,
        protection_str[protection_type], bssid, sta_mac);

    for (int i = 0; i < packet_count; i++) {
        usleep(100000);
        indigo_logger(LOG_LEVEL_DEBUG, "cmd: %s", cmd);
        fp = popen(cmd, "r");
        if (fp == NULL)
            goto done;

        memset(buffer, 0, sizeof(buffer));
        while (fgets(buffer, sizeof(buffer), fp) != NULL) {
            indigo_logger(LOG_LEVEL_DEBUG, "resp: %s", buffer);
            if (strstr(buffer, "OK")) {
                status = TLV_VALUE_STATUS_OK;
                message = TLV_VALUE_OK;            
            } else {
                status = TLV_VALUE_STATUS_NOT_OK;
                message = TLV_VALUE_NOT_OK;
                goto done;
            }
        }
        pclose(fp);
    }
done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int set_ap_mcs_rates_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    struct tlv_hdr *tlv;
    char phy[16], mcs[16], nss[16], mode[16];
    char command[S_BUFFER_LEN];
    char *ifname;
    int status = TLV_VALUE_STATUS_NOT_OK, recvd = 0, send = 0;
    char *message = TLV_VALUE_NOT_OK;

    /* TLV: TLV_PHYMODE */
    memset(phy, 0, sizeof(phy));
    tlv = find_wrapper_tlv_by_id(req, TLV_PHYMODE);
    if (tlv) {
        memcpy(phy, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_INFO, "PHY mode value: %s", phy);
    } else {
        goto done;
    }
    if (strcmp(phy, "11na") == 0) {
        snprintf(mode, sizeof(mode),"ht-mcs-5");
    } else if (strcmp(phy, "11bgn") == 0) {
        snprintf(mode, sizeof(mode),"ht-mcs-2.4");
    } else if (strcmp(phy, "11ac") == 0) {
        snprintf(mode, sizeof(mode),"vht-mcs-5");
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "Not supported PHY mode: %s", phy);
        goto done;
    }

    /* TLV: TLV_MCS_INDEX */
    memset(mcs, 0, sizeof(mcs));
    tlv = find_wrapper_tlv_by_id(req, TLV_MCS_INDEX);
    if (tlv) {
        memcpy(mcs, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_INFO, "MCS value: %s", mcs);
    } else {
        goto done;
    }

    /* TLV: TLV_TX_NSS */
    memset(nss, 0, sizeof(nss));
    tlv = find_wrapper_tlv_by_id(req, TLV_TX_NSS);
    if (tlv) {
        memcpy(nss, tlv->value, tlv->len);
        indigo_logger(LOG_LEVEL_INFO, "NSS value: %s", nss);
    }

    ifname = get_wireless_interface();
    if (nss[0] == 0) /* Only for HT mode */
        snprintf(command, sizeof(command), "iw dev %s set bitrates %s %s", ifname, mode, mcs);
    else
        snprintf(command, sizeof(command), "iw dev %s set bitrates %s %s:%s", ifname, mode, nss, mcs);
    system(command);

    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int start_tg_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    return tg_start_impl(req, resp);
}
static int stop_tg_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    return tg_stop_impl(req, resp);
}

static int get_tg_stats_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    return tg_get_stats_impl(req, resp);
}
static int tg_time_sync_tp_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    return tg_time_sync_impl(req, resp);
}
static int switch_sta_link_tp_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    struct tlv_hdr *tlv = NULL;
    char link_mac[18];

    tlv = find_wrapper_tlv_by_id(req, TLV_STA_MAC_ADDRESS);
    if (tlv) {
        memset(link_mac, 0, sizeof(link_mac));
        memcpy(link_mac, tlv->value, tlv->len < sizeof(link_mac) - 1 ? tlv->len : sizeof(link_mac) - 1);
        indigo_logger(LOG_LEVEL_INFO, "STA testbed switch link: link_mac=%s", link_mac);
        if (switch_mld_active_link(link_mac) == 0) {
            status = TLV_VALUE_STATUS_OK;
            message = TLV_VALUE_OK;
        }
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "Missing TLV_STA_MAC_ADDRESS in STA_SWITCH_LINK request");
    }

    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}

static int set_ap_hw_offload_handler(struct packet_wrapper *req, struct packet_wrapper *resp) {
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_NOT_OK;
    char buffer[16];
    struct tlv_hdr *tlv = NULL;

    memset(buffer, 0, sizeof(buffer));
    tlv = find_wrapper_tlv_by_id(req, TLV_DISABLE_HW_OFFLOAD);
    if (tlv) {
        memcpy(buffer, tlv->value, tlv->len);
        if (buffer[0] == '1') {
            disable_hw_offload();
            status = TLV_VALUE_STATUS_OK;
            message = TLV_VALUE_OK;
        } else if (buffer[0] == '0') {
            enable_hw_offload();
            status = TLV_VALUE_STATUS_OK;
            message = TLV_VALUE_OK;
        }
    }

    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);

    return 0;
}
