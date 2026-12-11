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

#ifndef _INDIGO_API_
#define _INDIGO_API_
#include "indigo_packet.h"

/* API */
#define NAME_SIZE     64

struct indigo_tlv {
    unsigned short id;
    char name[NAME_SIZE];
};

struct indigo_api {
    unsigned short type;
    char name[NAME_SIZE];
    int (*verify)(struct packet_wrapper *req, struct packet_wrapper *resp);
    int (*handle)(struct packet_wrapper *req, struct packet_wrapper *resp);
};

/* API definition */
#define API_VERSION                             0x01
#define API_RESERVED_BYTE                       0xff

/* Message type definition */
#define API_CMD_RESPONSE                        0x0000
#define API_CMD_ACK                             0x0001

#define API_AP_START_UP                         0x1000
#define API_AP_STOP                             0x1001
#define API_AP_CONFIGURE                        0x1002
#define API_AP_TRIGGER_CHANSWITCH               0x1003
#define API_AP_SEND_DISCONNECT                  0x1004
#define API_AP_SET_PARAM                        0x1005
#define API_AP_SEND_BTM_REQ                     0x1006
#define API_AP_START_WPS                        0x1008
#define API_AP_CONFIGURE_WSC                    0x1009
#define API_AP_REKEY_GTK                        0x100a
#define API_AP_SET_MCS_RATES                    0x100b
#define API_AP_SET_HW_OFFLOAD                   0x100c

#define API_STA_ASSOCIATE                       0x2000
#define API_STA_CONFIGURE                       0x2001
#define API_STA_DISCONNECT                      0x2002
#define API_STA_SEND_DISCONNECT                 0x2003
#define API_STA_REASSOCIATE                     0x2004
#define API_STA_SET_PARAM                       0x2005
#define API_STA_SEND_BTM_QUERY                  0x2006
#define API_STA_SEND_ANQP_QUERY                 0x2007
#define API_STA_START_UP                        0x2008
#define API_STA_SET_PHY_MODE                    0x2009
#define API_STA_SET_CHANNEL_WIDTH               0x200a
#define API_STA_POWER_SAVE                      0x200b
#define API_P2P_START_UP                        0x200c
#define API_P2P_FIND                            0x200d
#define API_P2P_LISTEN                          0x200e
#define API_P2P_ADD_GROUP                       0x200f
#define API_P2P_START_WPS                       0x2010
#define API_P2P_CONNECT                         0x2011
#define API_STA_HS2_ASSOCIATE                   0x2012
#define API_STA_ADD_CREDENTIAL                  0x2013
#define API_STA_SCAN                            0x2014
#define API_P2P_GET_INTENT_VALUE                0x2015
#define API_STA_START_WPS                       0x2016
#define API_STA_INSTALL_PPSMO                   0x2017
#define API_P2P_INVITE                          0x2018
#define API_P2P_STOP_GROUP                      0x2019
#define API_P2P_SET_SERV_DISC                   0x201a
#define API_STA_SEND_ICON_REQ                   0x201b
#define API_P2P_SET_EXT_LISTEN                  0x201c
#define API_STA_ENABLE_WSC                      0x201d
#define API_STA_INJECT_START                    0x201e
#define API_STA_INJECT_FRAME                    0x201f
#define API_STA_INJECT_STOP                     0x2020
/* RESERVED 0x2021-0x2022 */
#define API_STA_SET_DRIVER_PARAM                0x2023
#define API_STA_SWITCH_LINK                     0x2024

#define API_SNIFFER_START                       0x3000
#define API_SNIFFER_STOP                        0x3001
#define API_SNIFFER_UPLOAD_FILE                 0x3002
#define API_SNIFFER_FILTER                      0x3003

#define API_GET_IP_ADDR                         0x5000
#define API_GET_MAC_ADDR                        0x5001
#define API_GET_CONTROL_APP_VERSION             0x5002
#define API_START_LOOP_BACK_SERVER              0x5003
#define API_STOP_LOOP_BACK_SERVER               0x5004
#define API_CREATE_NEW_INTERFACE_BRIDGE_NETWORK 0x5005
#define API_ASSIGN_STATIC_IP                    0x5006
#define API_DEVICE_RESET                        0x5007
#define API_SEND_LOOP_BACK_DATA                 0x5008
#define API_STOP_LOOP_BACK_DATA                 0x5009
#define API_START_DHCP                          0x500a
#define API_STOP_DHCP                           0x500b
#define API_GET_WSC_PIN                         0x500c
#define API_GET_WSC_CRED                        0x500d
#define API_SEND_ARP_MSGS                       0x500e
#define API_TG_START                            0x500f
#define API_TG_STOP                             0x5010
#define API_TG_GET_STATS                        0x5011
#define API_TG_TIME_SYNC                        0x5012

/* TLV definition */
#define TLV_SSID                                0x0001
#define TLV_CHANNEL                             0x0002
#define TLV_WEP_KEY0                            0x0003
#define TLV_AUTH_ALGORITHM                      0x0004
#define TLV_WEP_DEFAULT_KEY                     0x0005
#define TLV_IEEE80211_D                         0x0006
#define TLV_IEEE80211_N                         0x0007
#define TLV_IEEE80211_AC                        0x0008
#define TLV_COUNTRY_CODE                        0x0009
#define TLV_WMM_ENABLED                         0x000a
#define TLV_WPA                                 0x000b
#define TLV_WPA_KEY_MGMT                        0x000c
#define TLV_RSN_PAIRWISE                        0x000d
#define TLV_WPA_PASSPHRASE                      0x000e
#define TLV_WPA_PAIRWISE                        0x000f
#define TLV_HT_CAPB                             0x0010
#define TLV_IEEE80211_H                         0x0011
#define TLV_IEEE80211_W                         0x0012
#define TLV_VHT_OPER_CHWIDTH                    0x0013
#define TLV_VHT_CAPB                            0x0014
#define TLV_IEEE8021_X                          0x0015
#define TLV_EAP_SERVER                          0x0016
#define TLV_AUTH_SERVER_ADDR                    0x0017
#define TLV_AUTH_SERVER_PORT                    0x0018
#define TLV_AUTH_SERVER_SHARED_SECRET           0x0019
#define TLV_INTERFACE_NAME                      0x001a
#define TLV_NEW_INTERFACE_NAME                  0x001b
#define TLV_FREQUENCY                           0x001c
#define TLV_BSS_IDENTIFIER                      0x001d
#define TLV_HW_MODE                             0x001e
#define TLV_VHT_OPER_CENTR_FREQ                 0x001f
#define TLV_RESET_TYPE                          0x0020
#define APP_TYPE                                0x0021
#define TLV_OP_CLASS                            0x0022
#define TLV_IE_OVERRIDE                         0x0023
#define TLV_HOME_FQDN                           0x0024
#define TLV_USERNAME                            0x0025
#define TLV_PREFER                              0x0026
#define TLV_CREDENTIAL_TYPE                     0x0027
#define TLV_ADDRESS                             0x0028
#define TLV_DISABLE_PMKSA_CACHING               0x0033
#define TLV_SAE_ANTI_CLOGGING_THRESHOLD         0x0034
#define TLV_STA_SSID                            0x0035
#define TLV_KEY_MGMT                            0x0036
#define TLV_STA_WEP_KEY0                        0x0037
#define TLV_WEP_TX_KEYIDX                       0x0038
#define TLV_GROUP                               0x0039
#define TLV_PSK                                 0x003a
#define TLV_PROTO                               0x003b
#define TLV_STA_IEEE80211_W                     0x003c
#define TLV_PAIRWISE                            0x003d
#define TLV_EAP                                 0x003e
#define TLV_PHASE2                              0x003f
#define TLV_IDENTITY                            0x0040
#define TLV_PASSWORD                            0x0041
#define TLV_CA_CERT                             0x0042
#define TLV_PHASE1                              0x0043
#define TLV_CLIENT_CERT                         0x0044
#define TLV_PRIVATE_KEY                         0x0045
#define TLV_EAPOL_M3_ELEMENTS                   0x0046
#define TLV_GTK_KDE_RANDOM_RESERVED_BITS        0x0047
#define TLV_STA_POWER_SAVE                      0x0052
#define TLV_STATIC_IP                           0x0055
#define TLV_DEBUG_LEVEL                         0x0057
#define TLV_DUT_IP_ADDRESS                      0x0058
#define TLV_HOSTAPD_FILE_NAME                   0x0059
#define TLV_ROLE                                0x005c
#define TLV_BAND                                0x005d
#define TLV_BSSID                               0x005e
#define TLV_ARP_TRANSMISSION_RATE               0x005f
#define TLV_ARP_TARGET_IP                       0x0060
#define TLV_ARP_FRAME_COUNT                     0x0062
#define TLV_FRAME_TYPE                          0x0063
#define TLV_ACTION_CATEGORY                     0x0064
#define TLV_ACTION_CODE                         0x0065
#define TLV_PACKET_COUNT                        0x0067
#define TLV_PACKET_TYPE                         0x0068
#define TLV_PACKET_RATE                         0x0069
#define TLV_PHYMODE                             0x006a
#define TLV_CHANNEL_WIDTH                       0x006b
#define TLV_PAC_FILE                            0x006d
#define TLV_STA_SAE_GROUPS                      0x006e
#define TLV_SAE_GROUPS                          0x0071
#define TLV_IEEE80211_AX                        0x0072
#define TLV_HE_OPER_CHWIDTH                     0x0073
#define TLV_HE_OPER_CENTR_FREQ                  0x0074
#define TLV_MBO                                 0x0075
#define TLV_MBO_CELL_DATA_CONN_PREF             0x0076
#define TLV_BSS_TRANSITION                      0x0077
#define TLV_INTERWORKING                        0x0078
#define TLV_RRM_NEIGHBOR_REPORT                 0x0079
#define TLV_RRM_BEACON_REPORT                   0x007a
#define TLV_COUNTRY3                            0x007b
#define TLV_MBO_CELL_CAPA                       0x007c
#define TLV_DOMAIN_MATCH                        0x007d
#define TLV_DOMAIN_SUFFIX_MATCH                 0x007e
#define TLV_MBO_ASSOC_DISALLOW                  0x007f
#define TLV_DISASSOC_IMMINENT                   0x0081
#define TLV_BSS_TERMINATION                     0x0082
#define TLV_DISASSOC_TIMER                      0x0083
#define TLV_BSS_TERMINATION_TSF                 0x0084
#define TLV_BSS_TERMINATION_DURATION            0x0085
#define TLV_REASSOCIAITION_RETRY_DELAY          0x0086
#define TLV_BTMQUERY_REASON_CODE                0x0087
#define TLV_CANDIDATE_LIST                      0x0088
#define TLV_ANQP_INFO_ID                        0x0089
#define TLV_GAS_COMEBACK_DELAY                  0x008a
#define TLV_SAE_PWE                             0x008d
#define TLV_OWE_GROUPS                          0x008e
#define TLV_STA_OWE_GROUP                       0x008f
#define TLV_HE_MU_EDCA                          0x0090
#define TLV_PROTECTION_TYPE                     0x0091
#define TLV_RSNXE_OVERRIDE_EAPOL                0x0092
#define TLV_TRANSITION_DISABLE                  0x0093
#define TLV_SAE_CONFIRM_IMMEDIATE               0x0094
#define TLV_RAND_MAC_ADDR                       0x0095
#define TLV_PREASSOC_RAND_MAC_ADDR              0x0096
#define TLV_RAND_ADDR_LIFETIME                  0x0097
#define TLV_DROP_SA                             0x0098
#define TLV_SERVER_CERT                         0x0099

#define TLV_CONTROL_INTERFACE                   0x009c
#define TLV_PACKET_SIZE                         0x009d
#define TLV_DUT_UDP_PORT                        0x009e
#define TLV_SKIP_6G_BSS_SECURITY_CHECK          0x00a1
#define TLV_OWE_TRANSITION_BSS_IDENTIFIER       0x00a2
#define TLV_FREQ_LIST                           0x00a3
#define TLV_BSSID_FILTER_LIST                   0x00a4
#define TLV_HE_BEACON_TX_SU_PPDU                0x00a5
#define TLV_HE_6G_ONLY                          0x00a6
#define TLV_HE_UNSOL_PR_RESP_CADENCE            0x00a7
#define TLV_HE_FILS_DISCOVERY_TX                0x00a8
#define TLV_HS20                                0x00a9
#define TLV_ACCESS_NETWORK_TYPE                 0x00aa
#define TLV_INTERNET                            0x00ab
#define TLV_VENUE_GROUP                         0x00ac
#define TLV_VENUE_TYPE                          0x00ad
#define TLV_HESSID                              0x00ae
#define TLV_OSU_SSID                            0x00af
#define TLV_ANQP_3GPP_CELL_NETWORK_INFO         0x00b0 
#define TLV_PROXY_ARP                           0x00b1
#define TLV_BSSLOAD_ENABLE                      0x00b2
#define TLV_ROAMING_CONSORTIUM                  0x00b3
#define TLV_NETWORK_AUTH_TYPE                   0x00b4
#define TLV_DOMAIN_LIST                         0x00b5
#define TLV_HS20_OPERATOR_FRIENDLY_NAME         0x00b6
#define TLV_NAI_REALM                           0x00b7
#define TLV_VENUE_NAME                          0x00b8
#define TLV_IPADDR_TYPE_AVAILABILITY            0x00b9
#define TLV_HS20_WAN_METRICS                    0x00ba
#define TLV_HS20_CONN_CAPABILITY                0x00bb
#define TLV_VENUE_URL                           0x00bc
#define TLV_OPERATOR_ICON_METADATA              0x00bd
#define TLV_OSU_PROVIDERS_LIST                  0x00be
#define TLV_OSU_PROVIDERS_NAI_LIST              0x00bf
#define TLV_REALM                               0x00c0
#define TLV_IMSI                                0x00c1
#define TLV_MILENAGE                            0x00c2
#define TLV_PPSMO_FILE                          0x00c3
#define TLV_OSU_SERVER_URI                      0x00c4
#define TLV_OSU_METHOD                          0x00c5
#define TLV_GO_INTENT                           0x00c6
#define TLV_WSC_METHOD                          0x00c7
#define TLV_PIN_METHOD                          0x00c8
#define TLV_PIN_CODE                            0x00c9
#define TLV_P2P_CONN_TYPE                       0x00ca
#define TLV_HS20_OPERATING_CLASS_INDICATION     0x00cb
#define TLV_WPS_ENABLE                          0x00cc
#define TLV_UPDATE_CONFIG                       0x00cd
#define TLV_EAP_FRAG_SIZE                       0x00ce
#define TLV_PERFORM_WPS_IE_FRAG                 0x00cf
#define TLV_ADVICE_OF_CHARGE                    0x00d0
#define TLV_IGNORE_BROADCAST_SSID               0x00d1
#define TLV_PERSISTENT                          0x00d2
#define TLV_WSC_CONFIG_ONLY                     0x00d3
#define TLV_ICON_FILE                           0x00d4
#define TLV_P2P_DISABLED                        0x00d5
#define TLV_MANAGE_P2P                          0x00d6
#define TLV_AP_STA_COEXIST                      0x00d7
#define TLV_WPS_INDEPENDENT                     0x00d8
#define TLV_LOCAL_PWR_CONST                     0x00d9
#define TLV_SPECTRUM_MGMT_REQ                   0x00da
#define TLV_CAPTURE_FILE                        0x00db
#define TLV_CAPTURE_FILTER                      0x00dc
#define TLV_CAPTURE_INFILE                      0x00dd
#define TLV_CAPTURE_OUTFILE                     0x00de
#define TLV_TP_IP_ADDRESS                       0x00df
#define TLV_WPS_ER_SUPPORT                      0x00e0
#define TLV_TEST_PLATFORM_ID                    0x00e1
// 00e2 - 00e5: used by sniffer agent
#define TLV_PMK                                 0x00e6
#define TLV_GROUP_MGMT_CIPHER                   0x00e7
#define TLV_GROUP_MGMT                          0x00e8
#define TLV_OPENSSL_CIPHERS                     0x00e9
#define TLV_BEACON_PROT                         0x00ea
#define TLV_IEEE80211_BE                        0x00eb
#define TLV_MLD_AP                              0x00ec
#define TLV_EHT_OPER_CHWIDTH                    0x00ed
#define TLV_EHT_OPER_CENTR_FREQ                 0x00ee
#define TLV_SAE_PASSWORD                        0x00ef
#define TLV_SAE_PK_MODIFIER                     0x00f0
#define TLV_SAE_PK_FILE                         0x00f1
#define TLV_WPA_GROUP_REKEY                     0x00f2
#define TLV_WPA_STRICT_REKEY                    0x00f3
#define TLV_OCV                                 0x00f4
#define TLV_MLD_FORCE_SINGLE_LINK               0x00f5
#define TLV_MLD_CONNECT_BAND_PREF               0x00f6
#define TLV_RX_SS_SUPPORT                       0x00f7
#define TLV_MCS_INDEX                           0x00f8
#define TLV_TX_NSS                              0x00f9
#define TLV_TG_SRV_IP                           0x00fa
#define TLV_TG_SRV_PORT                         0x00fb
#define TLV_TG_CLI_IP                           0x00fc
#define TLV_TG_CLI_PORT                         0x00fd
#define TLV_TRANS_PROTO                         0x00fe
#define TLV_TG_TYPE                             0x00ff
#define TLV_TG_DURATION                         0x0100
#define TLV_TG_LOG_TAG                          0x0101
#define TLV_TG_FRAMERATE                        0x0102
#define TLV_STA_HT_MCS                          0x0103
#define TLV_STA_VHT_CAPA                        0x0104
#define TLV_STA_VHT_CAPA_MASK                   0x0105
#define TLV_STA_VHT_RX_MCS_NSS_2                0x0106
#define TLV_STA_VHT_TX_MCS_NSS_2                0x0107
#define TLV_STA_VHT_RX_MCS_NSS_1                0x0108
#define TLV_STA_VHT_TX_MCS_NSS_1                0x0109
#define TLV_TOS                                 0x010a
#define TLV_RSN_OVERRIDE_KEY_MGMT               0x010b
#define TLV_RSN_OVERRIDE_PAIRWISE               0x010c
#define TLV_RSN_OVERRIDE_MFP                    0x010d
#define TLV_RSN_OVERRIDE_2_KEY_MGMT             0x010e
#define TLV_RSN_OVERRIDE_2_PAIRWISE             0x010f
#define TLV_RSN_OVERRIDE_2_MFP                  0x0110
#define TLV_RSNE_OVERRIDE                       0x0111
#define TLV_RSNOE_OVERRIDE                      0x0112
#define TLV_RSNO2E_OVERRIDE                     0x0113
#define TLV_STA_RSN_OVERRIDING                  0x0114
#define TLV_RSNXE_OVERRIDE                      0x0115
#define TLV_RSNXOE_OVERRIDE                     0x0116
#define TLV_EAPOL_KEY_RESERVED_RANDOM           0x0117
#define TLV_VENDOR_ELEMENTS                     0x0118
#define TLV_ASSOCRESP_ELEMENTS                  0x0119
#define TLV_HE_6G_REG_PWR_TYPE                  0x011a
#define TLV_ELEMENT_EXTEND                      0x011b
#define TLV_RNR                                 0x011c
#define TLV_LARGE_BEACON_VS_SIZE                0x011d
#define TLV_DTIM_PERIOD                         0x011e
#define TLV_ELEMENT_RESERVED_BITS               0x011f
#define TLV_ELEMENT_UNTESTED_BITS               0x0120
#define TLV_ML_CTRL_EXT_MLD_CAPA_PRES_BIT       0x0121
#define TLV_EHT_CAP_FUZZ_ENABLE                 0x0122
#define TLV_EHT_MAC_CAP_FUZZ_MASK               0x0123
#define TLV_EHT_PHY_CAP_FUZZ_MASK               0x0124
#define TLV_DISABLE_EML_CAPA                    0x0125
#define TLV_ML_ELEM_FUZZ_ENABLE                 0x0126
#define TLV_PER_STA_PROFILE_FUZZ_PAD            0x0127
#define TLV_CAPAB_INFO_FUZZ_MASK                0x0128
#define TLV_HE_MAC_CAP_FUZZ_MASK                0x0129
#define TLV_HE_PHY_CAP_FUZZ_MASK                0x012A
#define TLV_HE_CAP_FUZZ_ENABLE                  0x012B
#define TLV_ML_CTRL_FUZZ_MASK                   0x012C
#define TLV_EML_CAP_FUZZ_MASK                   0x012D
#define TLV_MLD_CAPA_OPS_FUZZ_MASK              0x012E
#define TLV_STA_CTRL_FUZZ_MASK                  0x012F
#define TLV_REG_CONN_RES_BITS                   0x0130
#define TLV_ML_PRES_BM_EXTEND                   0x0131
#define TLV_EXT_MLD_CAPA_OPS_FUZZ_MASK          0x0132
#define TLV_STA_MAC_ADDRESS                     0x0135
#define TLV_ASSOC_REQ_TARGET_LEN                0x0136
#define TLV_IEEE80211_BN                        0x0137
#define TLV_IP_VERSION                          0x0138
#define TLV_DHCP_CLIENT_ENABLE                  0x0139
#define TLV_DISABLE_HW_OFFLOAD                  0x013A
#define TLV_SECURITY_PROFILES                   0x013B
#define TLV_DHCP_POOL_START                     0x013C
#define TLV_DHCP_POOL_END                       0x013D
#define TLV_MLD_RANDOM_LINK_ADDR                0x013E
#define TLV_ASSOC_FRAME_ENCRYPTION              0x013F
#define TLV_PMKSA_CACHING_PRIVACY               0x0140
#define TLV_EPPKE_UNAUTH                        0x0141
#define TLV_EAP_USING_AUTH_FRAMES               0x0142
#define TLV_TG_ROLE                             0x0143
#define TLV_TG_ENHANCED_OUTPUT                  0x0144
#define TLV_TG_TRIP_TIMES                       0x0145
#define TLV_TG_HISTOGRAMS                       0x0146
#define TLV_TG_JITTER_HISTOGRAMS                0x0147
#define TLV_TG_TIME_SYNC_ROLE                   0x0148
#define TLV_TG_TIME_SYNC_SERVER_IP              0x0149

// class ResponseTLV
// List of TLV used in the QuickTrack API response and ACK messages from the DUT
#define TLV_MESSAGE                             0xa000
#define TLV_STATUS                              0xa001
#define TLV_DUT_WLAN_IP_ADDR                    0xa002
#define TLV_DUT_MAC_ADDR                        0xa003
#define TLV_CONTROL_APP_VERSION                 0xa004
#define TLV_LOOP_BACK_DATA_RECEIVED             0xa005
#define TLV_LOOP_BACK_DATA_SENT                 0xa006
#define TLV_ARP_RECV_NUM                        0xa007
#define TLV_TEST_PLATFORM_APP_VERSION           0xa008
#define TLV_LOOP_BACK_SERVER_PORT               0xa009
#define TLV_WSC_PIN_CODE                        0xa00a
#define TLV_P2P_INTENT_VALUE                    0xa00b
#define TLV_WSC_SSID                            0xa00c
#define TLV_WSC_WPA_KEY_MGMT                    0xa00d
#define TLV_WSC_WPA_PASSPHRASE                  0xa00e
#define TLV_PASSPOINT_ICON_CHECKSUM             0xa00f
#define TLV_TEST_SNIFFER_APP_VERSION            0xa010
// a011 - a013: used by sniffer agent
#define TLV_TEST_PLATFORM_WLAN_IP_ADDR          0xa014
#define TLV_TG_THROUGHPUT_MBPS                  0xa015
#define TLV_TG_LOSS_PCT                         0xa016
#define TLV_TG_LATENCY_MAX_MS                   0xa017
#define TLV_TG_OWD_P95_MS                       0xa018
#define TLV_TG_JITTER_P95_MS                    0xa019

/* TLV Value */
#define DUT_TYPE_STAUT                          0x01
#define DUT_TYPE_APUT                           0x02
#define DUT_TYPE_P2PUT                          0x03

#define TLV_BAND_24GHZ                          "2.4GHz"
#define TLV_BAND_5GHZ                           "5GHz"
#define TLV_BAND_6GHZ                           "6GHz"

#define TLV_VALUE_APP_VERSION                   "v2.1"
#define TLV_VALUE_OK                            "OK"
#define TLV_VALUE_NOT_OK                        "Failed"
#define TLV_VALUE_INSUFFICIENT_TLV              "TLV is insufficient to run the command"
#define TLV_VALUE_STATUS_OK                     0x30
#define TLV_VALUE_STATUS_NOT_OK                 0x31
#define TLV_VALUE_LOOP_BACK_STOP_OK             "Loopback server in idle state"
#define TLV_VALUE_HOSTAPD_STOP_OK               "AP stop completed : Hostapd service is inactive."
#define TLV_VALUE_HOSTAPD_STOP_NOT_OK           "Failed to stop hostapd service."
#define TLV_VALUE_WPA_SET_PARAMETER_OK          "Set parameter action was successful."
#define TLV_VALUE_WPA_SET_PARAMETER_NO_OK       "Failed to set parameter."
#define TLV_VALUE_WPA_PARAMETER_NOT_SUPPORT     "The set parameter is not supported"
#define TLV_VALUE_HOSTAPD_START_OK              "AP is up : Hostapd service is active"
#define TLV_VALUE_ASSIGN_STATIC_IP_OK           "Static IP successfully assigned to wireless interface"
#define TLV_VALUE_ASSIGN_STATIC_IP_NOT_OK       "Static IP failed to be assigned to wireless interface"
#define TLV_VALUE_LOOPBACK_SVR_START_OK         "Loop back server initialized"
#define TLV_VALUE_LOOPBACK_SVR_START_NOT_OK     "Failed to initialise loop back server"
#define TLV_VALUE_SEND_LOOPBACK_DATA_OK         "Send Loop back data successful"
#define TLV_VALUE_SEND_LOOPBACK_DATA_NOT_OK     "Send Loop back data failed"
#define TLV_VALUE_WIRELESS_INTERFACE_NOT_OK     "Wireless interface is not available"
#define TLV_VALUE_HOSTAPD_CTRL_NOT_OK           "Failed to connect to hostapd control interface"
#define TLV_VALUE_HOSTAPD_NOT_OK                "Failed to find hostapd PID"
#define TLV_VALUE_HOSTAPD_RESP_NOT_OK           "Hostapd response is failed"
#define TLV_VALUE_BROADCAST_ARP_TEST_OK         "Broadcast ARP test successful"
#define TLV_VALUE_BROADCAST_ARP_TEST_NOT_OK     "Broadcast ARP test failed"
#define TLV_VALUE_CREATE_BRIDGE_OK              "Bridge network is created successfully"
#define TLV_VALUE_CREATE_BRIDGE_NOT_OK          "Failed to create bridge network"
#define TLV_VALUE_START_DHCP_NOT_OK              "Failed to start DHCP server or client"
#define TLV_VALUE_DHCP_CLIENT_OK                "DHCP client obtained the leased IP address"
#define TLV_VALUE_DHCP_CLIENT_NOT_OK            "DHCP client failed to obtain the leased IP address"

#define TLV_VALUE_WPA_S_START_UP_OK             "wpa_supplicant is initialized successfully"
#define TLV_VALUE_WPA_S_START_UP_NOT_OK         "The wpa_supplicant was unable to initialize."
#define TLV_VALUE_WPA_S_ADD_CRED_OK             "Add credential to the STA successfully"
#define TLV_VALUE_WPA_S_ADD_CRED_NOT_OK         "Failed to add credential to the STA."
#define TLV_VALUE_WPA_S_STOP_NOT_OK             "Failed to stop wpa supplicant service."
#define TLV_VALUE_WPA_S_STOP_OK                 "QuickTrack tool STA was successfully disconnected"
#define TLV_VALUE_WPA_S_ASSOC_OK                "STA is up: WPA supplicant associated"
#define TLV_VALUE_WPA_S_ASSOC_NOT_OK            "WPA supplicant cannot associate with AP"
#define TLV_VALUE_WPA_S_DISCONNECT_OK           "Sent DISCONNECT message"
#define TLV_VALUE_WPA_S_DISCONNECT_NOT_OK       "Failed to send DISCONNECT message"
#define TLV_VALUE_WPA_S_RECONNECT_OK            "Sent RECONNECT message"
#define TLV_VALUE_WPA_S_RECONNECT_NOT_OK        "Failed to send RECONNECT message"
#define TLV_VALUE_WPA_S_CTRL_NOT_OK             "Failed to connect to WPA supplicant control interface"
#define TLV_VALUE_WPA_S_BTM_QUERY_OK            "Sent WNM_BSS_QUERY"
#define TLV_VALUE_WPA_S_BTM_QUERY_NOT_OK        "Failed to WNM_BSS_QUERY"
#define TLV_VALUE_WPA_S_SCAN_NOT_OK             "Failed to trigger SCAN"
#define TLV_VALUE_RESET_OK                      "Device reset successfully"
#define TLV_VALUE_RESET_NOT_OK                  "Failed to run Device reset"
#define TLV_VALUE_POWER_SAVE_OK                 "Set power save value successfully"
#define TLV_VALUE_POWER_SAVE_NOT_OK             "Failed to set power save value"
#define TLV_VALUE_TG_SRV_NOT_OK                 "Failed to start traffic generator server"
#define TLV_VALUE_TG_CLI_NOT_OK                 "Failed to start traffic generator client"
#define TLV_VALUE_TG_STOP_NOT_OK                "Failed to stop traffic generator"
#define TLV_VALUE_TG_STATS_NOT_OK               "Failed to read traffic generator statistics"
#define TLV_VALUE_TG_IPERF_NOT_OK               "Required iperf 2.2.x not found on this platform"
#define TLV_VALUE_TG_ROLE_NOT_OK                "Missing or invalid traffic generator role"
#define TLV_VALUE_TG_TIME_SYNC_NOT_OK           "Time sync (chrony) failed"

#define TLV_VALUE_P2P_FIND_NOT_OK               "Failed to trigger P2P find"
#define TLV_VALUE_P2P_LISTEN_NOT_OK             "Failed to trigger P2P listen"
#define TLV_VALUE_P2P_ADD_GROUP_NOT_OK          "Failed to add P2P group"
#define TLV_VALUE_P2P_START_WPS_NOT_OK          "Failed to start WPS on GO interface"
#define TLV_VALUE_P2P_CONNECT_NOT_OK            "Failed to trigger P2P connect"
#define TLV_VALUE_P2P_INVITE_NOT_OK             "Failed to invite P2P device"
#define TLV_VALUE_P2P_SET_SERV_DISC_NOT_OK      "Failed to set service discovery"
#define TLV_VALUE_P2P_SET_EXT_LISTEN_NOT_OK     "Failed to set extended listen timing"

#define TLV_VALUE_HS2_INSTALL_PPSMO_OK          "PPSMO file is installed"
#define TLV_VALUE_HS2_INSTALL_PPSMO_NOT_OK      "Failed to install PPSMO file"

#define TLV_VALUE_AP_START_WPS_NOT_OK           "Failed to start WPS on AP interface"
#define TLV_VALUE_AP_WSC_PIN_CODE_NOT_OK        "AP detects invalid PIN code"

#define RESET_TYPE_INIT                         0x01
#define RESET_TYPE_TEARDOWN                     0x02
#define RESET_TYPE_RECONFIGURE                  0x03

#define WPA_CTRL_OK                             "OK"
#define WPA_CTRL_FAIL                           "FAIL"

#define P2P_CONN_TYPE_JOIN                      0x01
#define P2P_CONN_TYPE_AUTH                      0x02

#define WPS_ENABLE_NORMAL                       0x01
#define WPS_ENABLE_OOB                          0x02

struct indigo_api* get_api_by_id(int id);
struct indigo_tlv* get_tlv_by_id(int id);
char* get_api_type_by_id(int id);

typedef int (*api_callback_func)(struct packet_wrapper *req, struct packet_wrapper *resp);
void register_api(int id, api_callback_func verify, api_callback_func handle);

void fill_wrapper_ack(struct packet_wrapper *wrapper, int seq, int status, char *reason);

void register_api(int id, api_callback_func verify, api_callback_func handle);
void fill_wrapper_message_hdr(struct packet_wrapper *wrapper, int msg_type, int seq);
void fill_wrapper_tlv_byte(struct packet_wrapper *wrapper, int id, char value);
void fill_wrapper_tlv_bytes(struct packet_wrapper *wrapper, int id, int len, char* value);

/* Solution Vendor */
void register_apis();
#endif // __INDIGO_API_
