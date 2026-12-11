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

#include "vendor_specific.h"
#include "indigo_api.h"
#include "utils.h"

/* Structure to initiate the API list and handlers */
struct indigo_api indigo_api_list[] = {
    /* Common */
    { API_CMD_RESPONSE, "CMD_RESPONSE", NULL, NULL },
    { API_CMD_ACK, "CMD_ACK", NULL, NULL },
    /* AP specific */
    { API_AP_START_UP, "AP_START_UP", NULL, NULL },
    { API_AP_STOP, "AP_STOP", NULL, NULL },
    { API_AP_CONFIGURE, "AP_CONFIGURE", NULL, NULL },
    { API_AP_TRIGGER_CHANSWITCH, "AP_TRIGGER_CHANSWITCH", NULL, NULL },
    { API_AP_SEND_DISCONNECT, "AP_SEND_DISCONNECT", NULL, NULL },
    { API_AP_SET_PARAM, "API_AP_SET_PARAM", NULL, NULL },
    { API_AP_SEND_BTM_REQ, "API_AP_SEND_BTM_REQ", NULL, NULL },
    { API_AP_START_WPS, "AP_START_WPS", NULL, NULL },
    { API_AP_CONFIGURE_WSC, "AP_CONFIGURE_WSC", NULL, NULL },
    { API_AP_REKEY_GTK, "AP_REKEY_GTK", NULL, NULL },
    { API_AP_SET_MCS_RATES, "AP_SET_MCS_RATES", NULL, NULL },
    { API_AP_SET_HW_OFFLOAD, "AP_SET_HW_OFFLOAD", NULL, NULL },
    /* Station specific */
    { API_STA_START_UP, "STA_START_UP", NULL, NULL },
    { API_STA_ASSOCIATE, "STA_ASSOCIATE", NULL, NULL },
    { API_STA_CONFIGURE, "STA_CONFIGURE", NULL, NULL },
    { API_STA_DISCONNECT, "STA_DISCONNECT", NULL, NULL },
    { API_STA_SEND_DISCONNECT, "STA_SEND_DISCONNECT", NULL, NULL },
    { API_STA_REASSOCIATE, "STA_REASSOCIATE", NULL, NULL },
    { API_STA_SET_PARAM, "STA_SET_PARAM", NULL, NULL },
    { API_STA_SEND_BTM_QUERY, "STA_SEND_BTM_QUERY", NULL, NULL },
    { API_STA_SEND_ANQP_QUERY, "STA_SEND_ANQP_QUERY", NULL, NULL },
    { API_STA_SET_PHY_MODE, "STA_SET_PHY_MODE", NULL, NULL },
    { API_STA_SET_DRIVER_PARAM, "STA_SET_DRIVER_PARAM", NULL, NULL },
    { API_STA_SET_CHANNEL_WIDTH, "STA_SET_CHANNEL_WIDTH", NULL, NULL },
    { API_STA_POWER_SAVE, "STA_POWER_SAVE", NULL, NULL },
    { API_STA_SCAN, "STA_SCAN", NULL, NULL },
    { API_STA_HS2_ASSOCIATE, "API_STA_HS2_ASSOCIATE", NULL, NULL },
    { API_STA_INSTALL_PPSMO, "API_STA_INSTALL_PPSMO", NULL, NULL },
    { API_P2P_START_UP, "P2P_START_UP", NULL, NULL },
    { API_P2P_FIND, "P2P_FIND", NULL, NULL },
    { API_P2P_LISTEN, "P2P_LISTEN", NULL, NULL },
    { API_P2P_ADD_GROUP, "P2P_ADD_GROUP", NULL, NULL },
    { API_P2P_START_WPS, "P2P_START_WPS", NULL, NULL },
    { API_P2P_CONNECT, "P2P_CONNECT", NULL, NULL },
    { API_STA_ADD_CREDENTIAL, "API_STA_ADD_CREDENTIAL", NULL, NULL },
    { API_P2P_GET_INTENT_VALUE, "P2P_GET_INTENT_VALUE", NULL, NULL },
    { API_STA_START_WPS, "STA_START_WPS", NULL, NULL },
    { API_P2P_INVITE, "P2P_INVITE", NULL, NULL },
    { API_P2P_STOP_GROUP, "P2P_STOP_GROUP", NULL, NULL },
    { API_P2P_SET_SERV_DISC, "P2P_SET_SERV_DISC", NULL, NULL },
    { API_STA_SEND_ICON_REQ, "STA_SEND_ICON_REQ", NULL, NULL },
    { API_P2P_SET_EXT_LISTEN, "P2P_SET_EXT_LISTEN", NULL, NULL },
    { API_STA_ENABLE_WSC, "STA_ENABLE_WSC", NULL, NULL },
    { API_STA_INJECT_START, "STA_INJECT_START", NULL, NULL },
    { API_STA_INJECT_FRAME, "STA_INJECT_FRAME", NULL, NULL },
    { API_STA_INJECT_STOP, "STA_INJECT_STOP", NULL, NULL }, 
    { API_TG_START, "TG_START", NULL, NULL },
    { API_TG_STOP, "TG_STOP", NULL, NULL },
    { API_TG_GET_STATS, "TG_GET_STATS", NULL, NULL },
    { API_TG_TIME_SYNC, "TG_TIME_SYNC", NULL, NULL },
    { API_STA_SWITCH_LINK, "STA_SWITCH_LINK", NULL, NULL },
    { API_SNIFFER_START, "SNIFFER_START", NULL, NULL },
    { API_SNIFFER_STOP, "SNIFFER_STOP", NULL, NULL },
    { API_SNIFFER_UPLOAD_FILE, "SNIFFER_UPLOAD_FILE", NULL, NULL },
    { API_SNIFFER_FILTER, "SNIFFER_FILTER", NULL, NULL },
    /* Network operation. E.g., get/set IP address, get MAC address, send the UDP data and reset */
    { API_GET_IP_ADDR, "GET_IP_ADDR", NULL, NULL },
    { API_GET_MAC_ADDR, "GET_MAC_ADDR", NULL, NULL },
    { API_GET_CONTROL_APP_VERSION, "GET_CONTROL_APP_VERSION", NULL, NULL },
    { API_START_LOOP_BACK_SERVER, "START_LOOP_BACK_SERVER", NULL, NULL },
    { API_STOP_LOOP_BACK_SERVER, "STOP_LOOP_BACK_SERVER", NULL, NULL },
    { API_CREATE_NEW_INTERFACE_BRIDGE_NETWORK, "CREATE_NEW_INTERFACE_BRIDGE_NETWORK", NULL, NULL },
    { API_ASSIGN_STATIC_IP, "ASSIGN_STATIC_IP", NULL, NULL },
    { API_DEVICE_RESET, "DEVICE_RESET", NULL, NULL },
    { API_SEND_LOOP_BACK_DATA, "SEND_LOOP_BACK_DATA", NULL, NULL },
    { API_STOP_LOOP_BACK_DATA, "STOP_LOOP_BACK_DATA", NULL, NULL },
    { API_START_DHCP, "START_DHCP", NULL, NULL },
    { API_STOP_DHCP, "STOP_DHCP", NULL, NULL },
    { API_GET_WSC_PIN, "GET_WSC_PIN", NULL, NULL },
    { API_GET_WSC_CRED, "GET_WSC_CRED", NULL, NULL },
    { API_SEND_ARP_MSGS, "API_SEND_ARP_MSGS", NULL, NULL },
};

/* Structure to declare the TLV list */
struct indigo_tlv indigo_tlv_list[] = {
    { TLV_SSID, "SSID" },
    { TLV_CHANNEL, "CHANNEL" },
    { TLV_WEP_KEY0, "WEP_KEY0" },
    { TLV_AUTH_ALGORITHM, "AUTH_ALGORITHM" },
    { TLV_WEP_DEFAULT_KEY, "WEP_DEFAULT_KEY" },
    { TLV_IEEE80211_D, "IEEE80211_D" },
    { TLV_IEEE80211_N, "IEEE80211_N" },
    { TLV_IEEE80211_AC, "IEEE80211_AC" },
    { TLV_COUNTRY_CODE, "COUNTRY_CODE" },
    { TLV_WMM_ENABLED, "WMM_ENABLED" },
    { TLV_WPA, "WPA" },
    { TLV_WPA_KEY_MGMT, "WPA_KEY_MGMT" },
    { TLV_RSN_PAIRWISE, "RSN_PAIRWISE" },
    { TLV_WPA_PASSPHRASE, "WPA_PASSPHRASE" },
    { TLV_WPA_PAIRWISE, "WPA_PAIRWISE" },
    { TLV_HT_CAPB, "HT_CAPB" },
    { TLV_IEEE80211_H, "IEEE80211_H" },
    { TLV_IEEE80211_W, "IEEE80211_W" },
    { TLV_VHT_OPER_CHWIDTH, "VHT_OPER_CHWIDTH" },
    { TLV_VHT_CAPB, "VHT_CAPB" },
    { TLV_IEEE8021_X, "IEEE8021_X" },
    { TLV_EAP_SERVER, "EAP_SERVER" },
    { TLV_AUTH_SERVER_ADDR, "AUTH_SERVER_ADDR" },
    { TLV_AUTH_SERVER_PORT, "AUTH_SERVER_PORT" },
    { TLV_AUTH_SERVER_SHARED_SECRET, "AUTH_SERVER_SHARED_SECRET" },
    { TLV_INTERFACE_NAME, "INTERFACE_NAME" },
    { TLV_NEW_INTERFACE_NAME, "NEW_INTERFACE_NAME" },
    { TLV_FREQUENCY, "FREQUENCY" },
    { TLV_BSS_IDENTIFIER, "BSS_IDENTIFIER" },
    { TLV_HW_MODE, "HW_MODE" },
    { TLV_VHT_OPER_CENTR_FREQ, "VHT_OPER_CENTR_FREQ" },
    { TLV_RESET_TYPE, "RESET_TYPE" },
    { APP_TYPE, "APP_TYPE" },
    { TLV_IE_OVERRIDE, "IE_OVERRIDE" },
    { TLV_HOME_FQDN, "HOME_FQDN"},
    { TLV_USERNAME, "USERNAME"},
    { TLV_PREFER, "PREFER"},
    { TLV_CREDENTIAL_TYPE, "CREDENTIAL_TYPE"},
    { TLV_ADDRESS, "ADDRESS" },
    { TLV_DISABLE_PMKSA_CACHING, "DISABLE_PMKSA_CACHING" },
    { TLV_SAE_ANTI_CLOGGING_THRESHOLD, "SAE_ANTI_CLOGGING_THRESHOLD" },
    { TLV_STA_SSID, "STA_SSID" },
    { TLV_KEY_MGMT, "KEY_MGMT" },
    { TLV_STA_WEP_KEY0, "STA_WEP_KEY0" },
    { TLV_WEP_TX_KEYIDX, "WEP_TX_KEYIDX" },
    { TLV_GROUP, "GROUP" },
    { TLV_PSK, "PSK" },
    { TLV_PROTO, "PROTO" },
    { TLV_STA_IEEE80211_W, "STA_IEEE80211_W" },
    { TLV_PAIRWISE, "PAIRWISE" },
    { TLV_EAP, "EAP" },
    { TLV_PHASE2, "PHASE2" },
    { TLV_IDENTITY, "IDENTITY" },
    { TLV_PASSWORD, "PASSWORD" },
    { TLV_CA_CERT, "CA_CERT" },
    { TLV_PHASE1, "PHASE1" },
    { TLV_CLIENT_CERT, "CLIENT_CERT" },
    { TLV_PRIVATE_KEY, "PRIVATE_KEY" },
    { TLV_EAPOL_M3_ELEMENTS, "EAPOL_M3_ELEMENTS" },
    { TLV_GTK_KDE_RANDOM_RESERVED_BITS, "GTK_KDE_RANDOM_RESERVED_BITS" },
    { TLV_STA_POWER_SAVE, "STA_POWER_SAVE" },
    { TLV_STATIC_IP, "STATIC_IP" },
    { TLV_DHCP_CLIENT_ENABLE, "DHCP_CLIENT_ENABLE" },
    { TLV_DHCP_POOL_START, "DHCP_POOL_START" },
    { TLV_DHCP_POOL_END, "DHCP_POOL_END" },
    { TLV_DISABLE_HW_OFFLOAD, "DISABLE_HW_OFFLOAD" },
    { TLV_SECURITY_PROFILES, "SECURITY_PROFILES" },
    { TLV_MLD_RANDOM_LINK_ADDR, "MLD_RANDOM_LINK_ADDR" },
    { TLV_ASSOC_FRAME_ENCRYPTION, "ASSOC_FRAME_ENCRYPTION" },
    { TLV_PMKSA_CACHING_PRIVACY, "PMKSA_CACHING_PRIVACY" },
    { TLV_EPPKE_UNAUTH, "EPPKE_UNAUTH" },
    { TLV_EAP_USING_AUTH_FRAMES, "EAP_USING_AUTH_FRAMES" },
    { TLV_DEBUG_LEVEL, "DEBUG_LEVEL" },
    { TLV_DUT_IP_ADDRESS, "DUT_IP_ADDRESS" },
    { TLV_HOSTAPD_FILE_NAME, "HOSTAPD_FILE_NAME" },
    { TLV_ROLE, "ROLE" },
    { TLV_BAND, "BAND" },
    { TLV_BSSID, "BSSID" },
    { TLV_ARP_TRANSMISSION_RATE, "ARP_TRANSMISSION_RATE" },
    { TLV_ARP_TARGET_IP, "ARP_TARGET_IP" },
    { TLV_ARP_FRAME_COUNT, "ARP_FRAME_COUNT" },
    { TLV_FRAME_TYPE, "FRAME_TYPE" },
    { TLV_ACTION_CATEGORY, "ACTION_CATEGORY" },
    { TLV_ACTION_CODE, "ACTION_CODE" },
    { TLV_PACKET_COUNT, "PACKET_COUNT" },
    { TLV_PACKET_TYPE, "PACKET_TYPE" },
    { TLV_PACKET_RATE, "PACKET_RATE" },
    { TLV_PHYMODE, "PHYMODE" },
    { TLV_CHANNEL_WIDTH, "CHANNEL_WIDTH" },
    { TLV_PAC_FILE, "PAC_FILE" },
    { TLV_STA_SAE_GROUPS, "STA_SAE_GROUPS" },
    { TLV_SAE_GROUPS, "SAE_GROUPS" },
    { TLV_IEEE80211_AX, "IEEE80211_AX" },
    { TLV_HE_OPER_CHWIDTH, "HE_OPER_CHWIDTH" },
    { TLV_HE_OPER_CENTR_FREQ, "HE_OPER_CENTR_FREQ" },
    { TLV_MBO, "MBO" },
    { TLV_MBO_CELL_DATA_CONN_PREF, "MBO_CELL_DATA_CONN_PREF" },
    { TLV_BSS_TRANSITION, "BSS_TRANSITION" },
    { TLV_INTERWORKING, "INTERWORKING" },
    { TLV_RRM_NEIGHBOR_REPORT, "RRM_NEIGHBOR_REPORT" },
    { TLV_RRM_BEACON_REPORT, "RRM_BEACON_REPORT" },
    { TLV_COUNTRY3, "COUNTRY3" },
    { TLV_MBO_CELL_CAPA, "MBO_CELL_CAPA" },
    { TLV_DOMAIN_MATCH, "TLV_DOMAIN_MATCH" },
    { TLV_DOMAIN_SUFFIX_MATCH, "TLV_DOMAIN_SUFFIX_MATCH" },
    { TLV_MBO_ASSOC_DISALLOW, "TLV_MBO_ASSOC_DISALLOW" },
    { TLV_DISASSOC_IMMINENT, "TLV_DISASSOC_IMMINENT" },
    { TLV_BSS_TERMINATION, "TLV_BSS_TERMINATION" },
    { TLV_DISASSOC_TIMER, "TLV_DISASSOC_TIMER" },
    { TLV_BSS_TERMINATION_TSF, "TLV_BSS_TERMINATION_TSF" },
    { TLV_BSS_TERMINATION_DURATION, "TLV_BSS_TERMINATION_DURATION" },
    { TLV_REASSOCIAITION_RETRY_DELAY, "TLV_REASSOCIAITION_RETRY_DELAY" },
    { TLV_BTMQUERY_REASON_CODE, "TLV_BTMQUERY_REASON_CODE" },
    { TLV_CANDIDATE_LIST, "TLV_CANDIDATE_LIST" },
    { TLV_ANQP_INFO_ID, "TLV_ANQP_INFO_ID" },
    { TLV_GAS_COMEBACK_DELAY, "TLV_GAS_COMEBACK_DELAY" },
    { TLV_SAE_PWE, "TLV_SAE_PWE" },
    { TLV_OWE_GROUPS, "TLV_OWE_GROUPS" },
    { TLV_STA_OWE_GROUP, "TLV_STA_OWE_GROUP" },
    { TLV_HE_MU_EDCA, "TLV_HE_MU_EDCA" },
    { TLV_PROTECTION_TYPE, "PROTECTION_TYPE" },
    { TLV_RSNXE_OVERRIDE_EAPOL, "TLV_RSNXE_OVERRIDE_EAPOL" },
    { TLV_TRANSITION_DISABLE, "TLV_TRANSITION_DISABLE" },
    { TLV_SAE_CONFIRM_IMMEDIATE, "SAE_CONFIRM_IMMEDIATE" },
    { TLV_SERVER_CERT, "SERVER_CERT" },
    { TLV_CONTROL_INTERFACE, "CONTROL_INTERFACE" },
    { TLV_PACKET_SIZE, "PACKET_SIZE" },
    { TLV_DUT_UDP_PORT, "DUT_UDP_PORT" },
    { TLV_OWE_TRANSITION_BSS_IDENTIFIER, "OWE_TRANSITION_BSS_IDENTIFIER" },
    { TLV_MESSAGE, "MESSAGE" },
    { TLV_STATUS, "STATUS" },
    { TLV_DUT_WLAN_IP_ADDR, "DUT_WLAN_IP_ADDR" },
    { TLV_DUT_MAC_ADDR, "DUT_MAC_ADDR" },
    { TLV_CONTROL_APP_VERSION, "CONTROL_APP_VERSION" },
    { TLV_FREQ_LIST, "FREQ_LIST" },
    { TLV_OP_CLASS, "OP_CLASS" },
    { TLV_HE_6G_ONLY, "HE_6G_ONLY"},
    { TLV_HE_UNSOL_PR_RESP_CADENCE, "UNSOL_PR_RESP_CADENCE" },
    { TLV_HE_FILS_DISCOVERY_TX, "FILS_DISCOERY_TX" },
    { TLV_SKIP_6G_BSS_SECURITY_CHECK, "SKIP_6G_BSS_SECURITY_CHECK" },
    { TLV_RAND_MAC_ADDR, "RAND_MAC_ADDR" },
    { TLV_PREASSOC_RAND_MAC_ADDR, "PREASSOC_RAND_MAC_ADDR" },
    { TLV_RAND_ADDR_LIFETIME, "RAND_ADDR_LIFETIME" },
    { TLV_HS20, "HS20" },
    { TLV_ACCESS_NETWORK_TYPE, "ACCESS_NETWORK_TYPE" },
    { TLV_INTERNET, "INTERNET" },
    { TLV_VENUE_GROUP, "VENUE_GROUP" },
    { TLV_VENUE_TYPE, "VENUE_TYPE" },
    { TLV_HESSID, "HESSID" },
    { TLV_ANQP_3GPP_CELL_NETWORK_INFO, "ANQP_3GPP_CELL_NETWORK_INFO" },
    { TLV_OSU_SSID, "OSU_SSID" },
    { TLV_PROXY_ARP, "PROXY_ARP" },
    { TLV_BSSLOAD_ENABLE, "BSSLOAD_ENABLE" },
    { TLV_ROAMING_CONSORTIUM, "ROAMING_CONSORTIUM" },
    { TLV_NETWORK_AUTH_TYPE, "NETWORK_AUTH_TYPE" },
    { TLV_DOMAIN_LIST, "DOMAIN_LIST" },
    { TLV_HS20_OPERATOR_FRIENDLY_NAME, "HS20_OPERATOR_FRIENDLY_NAME" },
    { TLV_NAI_REALM, "NAI_REALM" },
    { TLV_VENUE_NAME, "VENUE_NAME" },
    { TLV_IPADDR_TYPE_AVAILABILITY, "IPADDR_TYPE_AVAILABILITY" },
    { TLV_HS20_WAN_METRICS, "HS20_WAN_METRICS" },
    { TLV_HS20_CONN_CAPABILITY, "HS20_CONN_CAPABILITY"},
    { TLV_VENUE_URL, "VENUE_URL" },
    { TLV_OPERATOR_ICON_METADATA, "OPERATOR_ICON_METADATA" },
    { TLV_OSU_PROVIDERS_LIST, "OSU_PROVIDERS_LIST" },
    { TLV_OSU_PROVIDERS_NAI_LIST, "OSU_PROVIDERS_NAI_LIST" },
    { TLV_REALM, "REALM" },
    { TLV_IMSI, "IMSI" },
    { TLV_MILENAGE, "MILENAGE" },
    { TLV_BSSID_FILTER_LIST, "BSSID_FILTER_LIST" },
    { TLV_PPSMO_FILE, "PPSMO_FILE" },
    { TLV_OSU_SERVER_URI, "OSU_SERVER_URI" },
    { TLV_OSU_METHOD, "OSU_METHOD" },
    { TLV_GO_INTENT, "GO_INTENT" },
    { TLV_WSC_METHOD, "WSC_METHOD" },
    { TLV_PIN_METHOD, "PIN_METHOD" },
    { TLV_PIN_CODE, "PIN_CODE" },
    { TLV_P2P_CONN_TYPE, "P2P_CONN_TYPE" },
    { TLV_HS20_OPERATING_CLASS_INDICATION, "HS20_OPERATING_CLASS_INDICATION"},
    { TLV_WPS_ENABLE, "WPS_ENABLE" },
    { TLV_UPDATE_CONFIG, "UPDATE_CONFIG" },
    { TLV_EAP_FRAG_SIZE, "EAP_FRAG_SIZE" },
    { TLV_PERFORM_WPS_IE_FRAG, "PERFORM_WPS_IE_FRAG" },
    { TLV_ADVICE_OF_CHARGE, "ADVICE_OF_CHARGE"},
    { TLV_IGNORE_BROADCAST_SSID, "IGNORE_BROADCAST_SSID"},
    { TLV_PERSISTENT, "PERSISTENT_GROUP" },
    { TLV_WSC_CONFIG_ONLY, "WSC_CONFIG_ONLY" },
    { TLV_ICON_FILE, "ICON_FILE" },
    { TLV_P2P_DISABLED, "P2P_DISABLED" },
    { TLV_MANAGE_P2P, "MANAGE_P2P" },
    { TLV_AP_STA_COEXIST, "AP_STA_COEXIST" },
    { TLV_WPS_INDEPENDENT, "WPS_INDEPENDENT" },
    { TLV_LOCAL_PWR_CONST, "LOCAL_PWR_CONST" },
    { TLV_SPECTRUM_MGMT_REQ, "SPECTRUM_MGMT_REQ" },
    { TLV_CAPTURE_FILE, "CAPTURE_FILE" },
    { TLV_CAPTURE_FILTER, "CAPTURE_FILTER" },
    { TLV_CAPTURE_INFILE, "CAPTURE_INFILE" },
    { TLV_CAPTURE_OUTFILE, "CAPTURE_OUTFILE" },
    { TLV_TP_IP_ADDRESS, "TP_IP_ADDRESS" },
    { TLV_WPS_ER_SUPPORT, "WPS_ER_SUPPORT" },
    { TLV_TEST_PLATFORM_ID, "TEST_PLATFORM_ID" },
    { TLV_PMK, "PMK" },
    { TLV_GROUP_MGMT_CIPHER, "GROUP_MGMT_CIPHER" },
    { TLV_GROUP_MGMT, "GROUP_MGMT" },
    { TLV_OPENSSL_CIPHERS, "OPENSSL_CIPHERS" },
    { TLV_BEACON_PROT, "BEACON_PROTECTION" },
    { TLV_IEEE80211_BE, "IEEE80211_BE" },
    { TLV_MLD_AP, "MLD_AP" },
    { TLV_EHT_OPER_CHWIDTH, "EHT_OPER_CHWIDTH" },
    { TLV_EHT_OPER_CENTR_FREQ, "EHT_OPER_CENTR_FREQ" },
    { TLV_SAE_PASSWORD, "SAE_PASSWORD" },
    { TLV_SAE_PK_MODIFIER, "SAE_PK_MODIFIER" },
    { TLV_SAE_PK_FILE, "SAE_PK_FILE" },
    { TLV_WPA_GROUP_REKEY, "WPA_GROUP_REKEY" },
    { TLV_WPA_STRICT_REKEY, "WPA_STRICT_REKEY" },
    { TLV_OCV, "OCV" },
    { TLV_MLD_FORCE_SINGLE_LINK, "MLD_FORCE_SINGLE_LINK" },
    { TLV_MLD_CONNECT_BAND_PREF, "MLD_CONNECT_BAND_PREF" },
    { TLV_RX_SS_SUPPORT, "RX_SS_SUPPORT" },
    { TLV_MCS_INDEX, "MCS_INDEX" },
    { TLV_TX_NSS, "TX_NSS" },
    { TLV_TG_SRV_IP, "TG_SRV_IP" },
    { TLV_TG_SRV_PORT, "TG_SRV_PORT" },
    { TLV_TG_CLI_IP, "TG_CLI_IP" },
    { TLV_TG_CLI_PORT, "TG_CLI_PORT" },
    { TLV_TG_DURATION, "TG_DURATION" },
    { TLV_TG_LOG_TAG, "TG_LOG_TAG" },
    { TLV_TG_FRAMERATE, "TG_FRAMERATE" },
    { TLV_TOS, "TOS" },
    { TLV_TG_THROUGHPUT_MBPS, "TG_THROUGHPUT_MBPS" },
    { TLV_TG_LOSS_PCT, "TG_LOSS_PCT" },
    { TLV_TG_LATENCY_MAX_MS, "TG_LATENCY_MAX_MS" },
    { TLV_TG_OWD_P95_MS, "TG_OWD_P95_MS" },
    { TLV_TG_JITTER_P95_MS, "TG_JITTER_P95_MS" },
    { TLV_TG_ROLE, "TG_ROLE" },
    { TLV_TG_ENHANCED_OUTPUT, "TG_ENHANCED_OUTPUT" },
    { TLV_TG_TRIP_TIMES, "TG_TRIP_TIMES" },
    { TLV_TG_HISTOGRAMS, "TG_HISTOGRAMS" },
    { TLV_TG_JITTER_HISTOGRAMS, "TG_JITTER_HISTOGRAMS" },
    { TLV_TG_TIME_SYNC_ROLE, "TG_TIME_SYNC_ROLE" },
    { TLV_TG_TIME_SYNC_SERVER_IP, "TG_TIME_SYNC_SERVER_IP" },
    { TLV_TRANS_PROTO, "TRANS_PROTO" },
    { TLV_TG_TYPE, "TG_TYPE" },
    { TLV_STA_HT_MCS, "STA_HT_MCS" },
    { TLV_STA_VHT_CAPA, "STA_VHT_CAPA" },
    { TLV_STA_VHT_CAPA_MASK, "STA_VHT_CAPA_MASK" },
    { TLV_STA_VHT_RX_MCS_NSS_1, "STA_VHT_RX_MCS_NSS_1" },
    { TLV_STA_VHT_TX_MCS_NSS_1, "STA_VHT_TX_MCS_NSS_1" },
    { TLV_STA_VHT_RX_MCS_NSS_2, "STA_VHT_RX_MCS_NSS_2" },
    { TLV_STA_VHT_TX_MCS_NSS_2, "STA_VHT_TX_MCS_NSS_2" },
    { TLV_RSN_OVERRIDE_KEY_MGMT, "RSN_OVERRIDE_KEY_MGMT" },
    { TLV_RSN_OVERRIDE_PAIRWISE, "RSN_OVERRIDE_PAIRWISE" },
    { TLV_RSN_OVERRIDE_MFP, "RSN_OVERRIDE_MFP" },
    { TLV_RSN_OVERRIDE_2_KEY_MGMT, "RSN_OVERRIDE_2_KEY_MGMT" },
    { TLV_RSN_OVERRIDE_2_PAIRWISE, "RSN_OVERRIDE_2_PAIRWISE" },
    { TLV_RSN_OVERRIDE_2_MFP, "RSN_OVERRIDE_2_MFP" },
    { TLV_RSNE_OVERRIDE, "RSNE_OVERRIDE" },
    { TLV_RSNOE_OVERRIDE, "RSNOE_OVERRIDE" },
    { TLV_RSNO2E_OVERRIDE, "RSNO2E_OVERRIDE" },
    { TLV_STA_RSN_OVERRIDING, "STA_RSN_OVERRIDING" },
    { TLV_RSNXE_OVERRIDE, "RSNXE_OVERRIDE" },
    { TLV_RSNXOE_OVERRIDE, "RSNXOE_OVERRIDE" },
    { TLV_EAPOL_KEY_RESERVED_RANDOM, "EAPOL_KEY_RESERVED_RANDOM" },
    { TLV_VENDOR_ELEMENTS, "VENDOR_ELEMENTS" },
    { TLV_ASSOCRESP_ELEMENTS, "ASSOCRESP_ELEMENTS" },
    { TLV_HE_6G_REG_PWR_TYPE, "HE_6G_REG_PWR_TYPE" },
    { TLV_ELEMENT_EXTEND, "ELEMENT_EXTEND" },
    { TLV_RNR, "RNR" },
    { TLV_LARGE_BEACON_VS_SIZE, "LARGE_BEACON_VS_SIZE" },
    { TLV_DTIM_PERIOD, "DTIM_PERIOD" },
    { TLV_ELEMENT_RESERVED_BITS, "ELEMENT_RESERVED_BITS" },
    { TLV_ELEMENT_UNTESTED_BITS, "ELEMENT_UNTESTED_BITS" },
    { TLV_ML_CTRL_EXT_MLD_CAPA_PRES_BIT, "ML_CTRL_EXT_MLD_CAPA_PRES_BIT" },
    { TLV_EHT_CAP_FUZZ_ENABLE, "EHT_CAP_FUZZ_ENABLE" },
    { TLV_EHT_MAC_CAP_FUZZ_MASK, "EHT_MAC_CAP_FUZZ_MASK" },
    { TLV_EHT_PHY_CAP_FUZZ_MASK, "EHT_PHY_CAP_FUZZ_MASK" },
    { TLV_DISABLE_EML_CAPA, "DISABLE_EML_CAPA" },
    { TLV_ML_ELEM_FUZZ_ENABLE, "ML_ELEM_FUZZ_ENABLE" },
    { TLV_PER_STA_PROFILE_FUZZ_PAD, "PER_STA_PROFILE_FUZZ_PAD" },
    { TLV_CAPAB_INFO_FUZZ_MASK, "CAPAB_INFO_FUZZ_MASK" },
    { TLV_HE_MAC_CAP_FUZZ_MASK, "HE_MAC_CAP_FUZZ_MASK" },
    { TLV_HE_PHY_CAP_FUZZ_MASK, "HE_PHY_CAP_FUZZ_MASK" },
    { TLV_HE_CAP_FUZZ_ENABLE, "HE_CAP_FUZZ_ENABLE" },
    { TLV_ML_CTRL_FUZZ_MASK, "ML_CTRL_FUZZ_MASK" },
    { TLV_EML_CAP_FUZZ_MASK, "EML_CAP_FUZZ_MASK" },
    { TLV_MLD_CAPA_OPS_FUZZ_MASK, "MLD_CAPA_OPS_FUZZ_MASK" },
    { TLV_STA_CTRL_FUZZ_MASK, "STA_CTRL_FUZZ_MASK" },
    { TLV_REG_CONN_RES_BITS, "REG_CONN_RES_BITS" },
    { TLV_ML_PRES_BM_EXTEND, "ML_PRES_BM_EXTEND" },
    { TLV_EXT_MLD_CAPA_OPS_FUZZ_MASK, "EXT_MLD_CAPA_OPS_FUZZ_MASK" },
    { TLV_STA_MAC_ADDRESS, "STA_MAC_ADDRESS" },
    { TLV_ASSOC_REQ_TARGET_LEN, "ASSOC_REQ_TARGET_LEN" },
    { TLV_IEEE80211_BN, "IEEE80211_BN" },
    { TLV_IP_VERSION, "IP_VERSION" },
};

/* Find the type of the API stucture by the ID from the list */
char* get_api_type_by_id(int id) {
    int i = 0;
    for (i = 0; i < sizeof(indigo_api_list)/sizeof(struct indigo_api); i++) {
        if (id == indigo_api_list[i].type) {
            return indigo_api_list[i].name;
        }
    }
    return "Unknown";
}

/* Find the API stucture by the ID from the list */
struct indigo_api* get_api_by_id(int id) {
    int i = 0;
    for (i = 0; i < sizeof(indigo_api_list)/sizeof(struct indigo_api); i++) {
        if (id == indigo_api_list[i].type) {
            return &indigo_api_list[i];
        }
    }
    return NULL;
}

/* Find the TLV by the ID from the list */
struct indigo_tlv* get_tlv_by_id(int id) {
    int i = 0;

    for (i = 0; i < sizeof(indigo_tlv_list)/sizeof(struct indigo_tlv); i++) {
        if (id == indigo_tlv_list[i].id) {
            return &indigo_tlv_list[i];
        }
    }
    return NULL;
}

/* The generic function generates the ACK/NACK response */
/* seq:    integer which should match the sequence of the request */
/* status: 0 - ACK, 1 - NACK */
/* reason: string for the reason code */
void fill_wrapper_ack(struct packet_wrapper *wrapper, int seq, int status, char *reason) {
    wrapper->hdr.version = API_VERSION;
    wrapper->hdr.type = API_CMD_ACK;
    wrapper->hdr.seq = seq;
    wrapper->hdr.reserved = API_RESERVED_BYTE;
    wrapper->hdr.reserved2 = API_RESERVED_BYTE;

    wrapper->tlv_num =  2;
    wrapper->tlv[0] = malloc(sizeof(struct tlv_hdr));
    wrapper->tlv[0]->id = TLV_STATUS;
    wrapper->tlv[0]->len = 1;
    wrapper->tlv[0]->value = (char*)malloc(wrapper->tlv[0]->len);
    wrapper->tlv[0]->value[0] = status;

    wrapper->tlv[1] = malloc(sizeof(struct tlv_hdr));
    wrapper->tlv[1]->id = TLV_MESSAGE;
    wrapper->tlv[1]->len = strlen(reason);
    wrapper->tlv[1]->value = (char*)malloc(wrapper->tlv[1]->len);
    memcpy(wrapper->tlv[1]->value, reason, wrapper->tlv[1]->len);
}

/* Provide the function to register the API handler */
void register_api(int id, api_callback_func verify, api_callback_func handle) {
    struct indigo_api *api = NULL;

    api = get_api_by_id(id);
    if (api) {
        api->verify = verify;
        api->handle = handle;
    } else {
        indigo_logger(LOG_LEVEL_ERROR, "API 0x%04x has no callback function", id);
    }
}

/* Fill the message header structure to the wrapper */
void fill_wrapper_message_hdr(struct packet_wrapper *wrapper, int msg_type, int seq) {
    wrapper->hdr.version = API_VERSION;
    wrapper->hdr.type = msg_type;
    wrapper->hdr.seq = seq;
    wrapper->hdr.reserved = API_RESERVED_BYTE;
    wrapper->hdr.reserved2 = API_RESERVED_BYTE;
}

/* Fill the TLV structure to the wrapper (for one byte value) */
void fill_wrapper_tlv_byte(struct packet_wrapper *wrapper, int id, char value) {
    wrapper->tlv[wrapper->tlv_num] = malloc(sizeof(struct tlv_hdr));
    wrapper->tlv[wrapper->tlv_num]->id = id;
    wrapper->tlv[wrapper->tlv_num]->len = 1;
    wrapper->tlv[wrapper->tlv_num]->value = (char*)malloc(1);
    wrapper->tlv[wrapper->tlv_num]->value[0] = value;
    wrapper->tlv_num++;
}

/* Fill the TLV structure to the wrapper (for multiple bytes value) */
void fill_wrapper_tlv_bytes(struct packet_wrapper *wrapper, int id, int len, char* value) {
    wrapper->tlv[wrapper->tlv_num] = malloc(sizeof(struct tlv_hdr));
    wrapper->tlv[wrapper->tlv_num]->id = id;
    wrapper->tlv[wrapper->tlv_num]->len = len;
    wrapper->tlv[wrapper->tlv_num]->value = (char*)malloc(len);
    memcpy(wrapper->tlv[wrapper->tlv_num]->value, value, len);
    wrapper->tlv_num++;
}
