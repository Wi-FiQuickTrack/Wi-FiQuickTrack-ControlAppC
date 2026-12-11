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

#ifndef _INDIGO_API_CALLBACK
#define _INDIGO_API_CALLBACK


#define LOOPBACK_TIMEOUT 180

struct tlv_to_config_name {
    unsigned short tlv_id;
    char config_name[NAME_SIZE];
    int quoted;
};

struct anqp_tlv_to_config_name {
    char element[NAME_SIZE];
    char config[NAME_SIZE];
};

struct tlv_to_config_name maps[] = {
    /* hapds */
    { TLV_SSID, "ssid", 0 },
    { TLV_CHANNEL, "channel", 0 },
    { TLV_WEP_KEY0, "wep_key0", 0 },
    { TLV_HW_MODE, "hw_mode", 0 },
    { TLV_AUTH_ALGORITHM, "auth_algs", 0 },
    { TLV_WEP_DEFAULT_KEY, "wep_default_key", 0 },
    { TLV_IEEE80211_D, "ieee80211d", 0 },
    { TLV_IEEE80211_N, "ieee80211n", 0 },
    { TLV_IEEE80211_AC, "ieee80211ac", 0 },
    { TLV_COUNTRY_CODE, "country_code", 0 },
    { TLV_WMM_ENABLED, "wmm_enabled", 0 },
    { TLV_WPA, "wpa", 0 },
    { TLV_WPA_KEY_MGMT, "wpa_key_mgmt", 0 },
    { TLV_RSN_PAIRWISE, "rsn_pairwise", 0 },
    { TLV_WPA_PASSPHRASE, "wpa_passphrase", 0 },
    { TLV_WPA_PAIRWISE, "wpa_pairwise", 0 },
    { TLV_HT_CAPB, "ht_capab", 0 },
    { TLV_IEEE80211_W, "ieee80211w", 0 },
    { TLV_IEEE80211_H, "ieee80211h", 0 },
    { TLV_VHT_OPER_CHWIDTH, "vht_oper_chwidth", 0 },
    { TLV_VHT_OPER_CENTR_FREQ, "vht_oper_centr_freq_seg0_idx", 0 },
    { TLV_VHT_CAPB, "vht_capab", 0 },
    { TLV_IEEE8021_X, "ieee8021x", 0 },
    { TLV_EAP_SERVER, "eap_server", 0 },
    { TLV_AUTH_SERVER_ADDR, "auth_server_addr", 0 },
    { TLV_AUTH_SERVER_PORT, "auth_server_port", 0 },
    { TLV_AUTH_SERVER_SHARED_SECRET, "auth_server_shared_secret", 0 },
    { TLV_IE_OVERRIDE, "own_ie_override", 0 }, // HostAPD Python Interface
    { TLV_SAE_ANTI_CLOGGING_THRESHOLD, "sae_anti_clogging_threshold", 0 }, // HostAPD Python Interface
    { TLV_DISABLE_PMKSA_CACHING, "disable_pmksa_caching", 0 },  // HostAPD Python Interface
    { TLV_EAPOL_M3_ELEMENTS, "eapol_m3_elements", 0 },
    { TLV_GTK_KDE_RANDOM_RESERVED_BITS, "gtk_kde_random_reserved_bits", 0 },
    { TLV_SAE_GROUPS, "sae_groups", 0 },
    { TLV_IEEE80211_AX, "ieee80211ax", 0 },
    { TLV_HE_OPER_CHWIDTH, "he_oper_chwidth", 0 },
    { TLV_HE_OPER_CENTR_FREQ, "he_oper_centr_freq_seg0_idx", 0 },
    { TLV_MBO, "mbo", 0 },
    { TLV_MBO_CELL_DATA_CONN_PREF, "mbo_cell_data_conn_pref", 0 },
    { TLV_BSS_TRANSITION, "bss_transition", 0 },
    { TLV_INTERWORKING, "interworking", 0 },
    { TLV_RRM_NEIGHBOR_REPORT, "rrm_neighbor_report", 0 },
    { TLV_RRM_BEACON_REPORT, "rrm_beacon_report", 0 },
    { TLV_COUNTRY3, "country3", 0 },
    { TLV_MBO_CELL_CAPA, "mbo_cell_capa", 0 },
    { TLV_MBO_ASSOC_DISALLOW, "mbo_assoc_disallow", 0 },
    { TLV_GAS_COMEBACK_DELAY, "gas_comeback_delay", 0 },
    { TLV_SAE_PWE, "sae_pwe", 0 },
    { TLV_OWE_GROUPS, "owe_groups", 0 },
    { TLV_HE_MU_EDCA, "he_mu_edca_qos_info_param_count", 0 },
    { TLV_TRANSITION_DISABLE, "transition_disable", 0 },
    { TLV_CONTROL_INTERFACE, "ctrl_interface", 0 },
    { TLV_RSNXE_OVERRIDE_EAPOL, "rsnxe_override_eapol", 0 },
    { TLV_SAE_CONFIRM_IMMEDIATE, "sae_confirm_immediate", 0 },
    { TLV_OWE_TRANSITION_BSS_IDENTIFIER, "owe_transition_ifname", 0 },
    { TLV_OP_CLASS, "op_class", 0 },
    { TLV_HE_UNSOL_PR_RESP_CADENCE, "unsol_bcast_probe_resp_interval", 0 },
    { TLV_HE_FILS_DISCOVERY_TX, "fils_discovery_max_interval", 0 },
    { TLV_SKIP_6G_BSS_SECURITY_CHECK, "skip_6g_bss_security_check", 0 },
    { TLV_HS20, "hs20", 0 },
    { TLV_ACCESS_NETWORK_TYPE, "access_network_type", 0 },
    { TLV_INTERNET, "internet", 0 },
    { TLV_VENUE_GROUP, "venue_group", 0 },
    { TLV_VENUE_TYPE, "venue_type", 0 },
    { TLV_HESSID, "hessid", 0 },
    { TLV_ANQP_3GPP_CELL_NETWORK_INFO, "anqp_3gpp_cell_net", 0 },
    { TLV_OSU_SSID, "osu_ssid", 0 },
    { TLV_PROXY_ARP, "proxy_arp", 0 },
    { TLV_OSU_SERVER_URI, "osu_server_uri", 0 },
    { TLV_OSU_METHOD, "osu_method_list", 0 },
    { TLV_DOMAIN_LIST, "domain_name", 0 },
    { TLV_IGNORE_BROADCAST_SSID, "ignore_broadcast_ssid", 0 },
    { TLV_MANAGE_P2P, "manage_p2p", 0 },
    { TLV_WPS_INDEPENDENT, "wps_independent", 0 },
    { TLV_LOCAL_PWR_CONST, "local_pwr_constraint", 0 },
    { TLV_SPECTRUM_MGMT_REQ, "spectrum_mgmt_required", 0 },
    { TLV_GROUP_MGMT_CIPHER, "group_mgmt_cipher", 0 },
    { TLV_IEEE80211_BE, "ieee80211be", 0 },
    { TLV_MLD_AP, "mld_ap", 0 },
    { TLV_EHT_OPER_CHWIDTH, "eht_oper_chwidth", 0 },
    { TLV_EHT_OPER_CENTR_FREQ, "eht_oper_centr_freq_seg0_idx", 0 },
    { TLV_WPA_GROUP_REKEY, "wpa_group_rekey", 0 },
    { TLV_WPA_STRICT_REKEY, "wpa_strict_rekey", 0 },
    { TLV_RX_SS_SUPPORT, "rx_ss_support", 0 },
    { TLV_RSN_OVERRIDE_KEY_MGMT, "rsn_override_key_mgmt", 0 },
    { TLV_RSN_OVERRIDE_PAIRWISE, "rsn_override_pairwise", 0 },
    { TLV_RSN_OVERRIDE_MFP, "rsn_override_mfp", 0 },
    { TLV_RSN_OVERRIDE_2_KEY_MGMT, "rsn_override_key_mgmt_2", 0 },
    { TLV_RSN_OVERRIDE_2_PAIRWISE, "rsn_override_pairwise_2", 0 },
    { TLV_RSN_OVERRIDE_2_MFP, "rsn_override_mfp_2", 0 },
    { TLV_RSNE_OVERRIDE, "rsne_override", 0 },
    { TLV_RSNOE_OVERRIDE, "rsnoe_override", 0 },
    { TLV_RSNO2E_OVERRIDE, "rsno2e_override", 0 },
    { TLV_RSNXE_OVERRIDE, "rsnxe_override", 0 },
    { TLV_RSNXOE_OVERRIDE, "rsnxoe_override", 0 },
    { TLV_EAPOL_KEY_RESERVED_RANDOM, "eapol_key_reserved_random", 0 },
    { TLV_VENDOR_ELEMENTS, "vendor_elements", 0 },
    { TLV_ASSOCRESP_ELEMENTS, "assocresp_elements", 0 },
    { TLV_HE_6G_REG_PWR_TYPE, "he_6ghz_reg_pwr_type", 0 },
    { TLV_ELEMENT_EXTEND, "element_extend", 0 },
    { TLV_RNR, "rnr", 0 },
    { TLV_DTIM_PERIOD, "dtim_period", 0 },
    { TLV_ELEMENT_RESERVED_BITS, "element_reserved_bits", 0 },
    { TLV_ELEMENT_UNTESTED_BITS, "element_untested_bits", 0 },
    { TLV_ML_CTRL_EXT_MLD_CAPA_PRES_BIT, "ml_ctrl_ext_mld_capa_pres_bit", 0 },
    { TLV_IEEE80211_BN, "ieee80211bn", 0 },
    { TLV_SECURITY_PROFILES, "security_profiles", 0 },
    { TLV_ASSOC_FRAME_ENCRYPTION, "assoc_frame_encryption", 0 },
    { TLV_PMKSA_CACHING_PRIVACY, "pmksa_caching_privacy", 0 },
    { TLV_EPPKE_UNAUTH, "eppke_unauth", 0 },
    { TLV_EAP_USING_AUTH_FRAMES, "eap_using_authentication_frames", 0 },

    /* wpas, seperate? */
    { TLV_STA_SSID, "ssid", 1 },
    { TLV_KEY_MGMT, "key_mgmt", 0 },
    { TLV_STA_WEP_KEY0, "wep_key0", 0 },
    { TLV_WEP_TX_KEYIDX, "wep_tx_keyidx", 0 },
    { TLV_GROUP, "group", 0 },
    { TLV_PSK, "psk", 1 },
    { TLV_PROTO, "proto", 0 },
    { TLV_STA_IEEE80211_W, "ieee80211w", 0 },
    { TLV_PAIRWISE, "pairwise", 0 },
    { TLV_EAP, "eap", 0 },
    { TLV_PHASE1, "phase1", 1 },
    { TLV_PHASE2, "phase2", 1 },
    { TLV_IDENTITY, "identity", 1 },
    { TLV_PASSWORD, "password", 1 },
    { TLV_CA_CERT, "ca_cert", 1 },
    { TLV_SERVER_CERT, "ca_cert", 1 },
    { TLV_PRIVATE_KEY, "private_key", 1 },
    { TLV_CLIENT_CERT, "client_cert", 1 },
    { TLV_DOMAIN_MATCH, "domain_match", 1 },
    { TLV_DOMAIN_SUFFIX_MATCH, "domain_suffix_match", 1 },
    { TLV_PAC_FILE, "pac_file", 1 },
    { TLV_STA_OWE_GROUP, "owe_group", 0 },
    { TLV_BSSID, "bssid", 0 },
    { TLV_REALM, "realm", 1 },
    { TLV_IMSI, "imsi", 1 },    
    { TLV_MILENAGE, "milenage", 1 },
    { TLV_BSSID_FILTER_LIST, "bssid_filter", 0 },
    { TLV_USERNAME, "username", 1 },
    { TLV_HOME_FQDN, "domain", 1 },
    { TLV_PREFER, "priority", 0 },
    { TLV_GROUP_MGMT, "group_mgmt", 0 },
    { TLV_SAE_PASSWORD, "sae_password", 1 },
    { TLV_STA_HT_MCS, "ht_mcs", 1 },
    { TLV_STA_VHT_CAPA, "vht_capa", 0 },
    { TLV_STA_VHT_CAPA_MASK, "vht_capa_mask", 0 },
    { TLV_STA_VHT_RX_MCS_NSS_1, "vht_rx_mcs_nss_1", 0 },
    { TLV_STA_VHT_TX_MCS_NSS_1, "vht_tx_mcs_nss_1", 0 },
    { TLV_STA_VHT_RX_MCS_NSS_2, "vht_rx_mcs_nss_2", 0 },
    { TLV_STA_VHT_TX_MCS_NSS_2, "vht_tx_mcs_nss_2", 0 },
    { TLV_STA_RSN_OVERRIDING, "rsn_overriding", 0 },

    /* hapd + wpas */
    { TLV_EAP_FRAG_SIZE, "fragment_size", 0 },
    { TLV_OPENSSL_CIPHERS, "openssl_ciphers", 1 },
    { TLV_BEACON_PROT, "beacon_prot", 0 },
    { TLV_OCV, "ocv", 0},
};

struct tlv_to_config_name semicolon_list[] = {
    { TLV_ROAMING_CONSORTIUM, "roaming_consortium", 0 },
};

struct anqp_tlv_to_config_name anqp_maps[] = {
    { "NeighborReportReq", "272" },
    { "QueryListWithCellPref", "mbo:2" },
    { "ANQPCapaList", "257" },
    { "VenueNameInfo", "258" },
    { "NetworkAuthTypeInfo", "260" },
    { "RoamingConsortium", "261" },
    { "IPAddrTypeInfo", "262" },
    { "NAIRealm", "263" },
    { "3GPPCellNetwork", "264" },
    { "DomainName", "268" },
    { "VenueUrl", "277" },
    { "AdviceOfCharge", "278" },
    { "HSCapaList", "hs20:2" },
    { "OperFriendlyName", "hs20:3" },
    { "WANMetrics", "hs20:4" },
    { "ConnCapa", "hs20:5" },
    { "NAIHomeRealm", "hs20:6" },
    { "OperatingClass", "hs20:7" },
    { "OSUProvidersList", "hs20:8" },
    { "IconReq", "hs20:10" },
    { "IconBinaryFile", "hs20:11" },
    { "OperatorIcon", "hs20:12" },
    { "OSUProvidersNaiList", "hs20:13" },
};

struct tlv_to_config_name wifi7_maps[] = {
    { TLV_IEEE80211_BE, "ieee80211be", 0 },
    { TLV_MLD_AP, "mld_ap", 0 },
    { TLV_EHT_OPER_CHWIDTH, "eht_oper_chwidth", 0 },
    { TLV_EHT_OPER_CENTR_FREQ, "eht_oper_centr_freq_seg0_idx", 0 },
};

char* find_tlv_config_name(int tlv_id) {
    int i;
    for (i = 0; i < sizeof(maps)/sizeof(struct tlv_to_config_name); i++) {
        if (tlv_id == maps[i].tlv_id) {
            return maps[i].config_name;
        }
    }
    return NULL;
}

struct tlv_to_config_name* find_tlv_config(int tlv_id) {
    int i;
    for (i = 0; i < sizeof(maps)/sizeof(struct tlv_to_config_name); i++) {
        if (tlv_id == maps[i].tlv_id) {
            return &maps[i];
        }
    }
    return NULL;
}

struct tlv_to_config_name* find_tlv_11be_config(int tlv_id) {
    int i;
    for (i = 0; i < sizeof(wifi7_maps)/sizeof(struct tlv_to_config_name); i++) {
        if (tlv_id == wifi7_maps[i].tlv_id) {
            return &wifi7_maps[i];
        }
    }
    return NULL;
}

struct tlv_to_config_name wpas_global_maps[] = {
    { TLV_STA_SAE_GROUPS, "sae_groups", 0 },
    { TLV_MBO_CELL_CAPA, "mbo_cell_capa", 0 },
    { TLV_SAE_PWE, "sae_pwe", 0 },
    { TLV_CONTROL_INTERFACE, "ctrl_interface", 0 },
    { TLV_RAND_MAC_ADDR, "mac_addr", 0 },
    { TLV_PREASSOC_RAND_MAC_ADDR, "preassoc_mac_addr", 0 },
    { TLV_RAND_ADDR_LIFETIME, "rand_addr_lifetime", 0 },
    { TLV_HS20, "hs20", 0 },
    { TLV_INTERWORKING, "interworking", 0 },
    { TLV_HESSID, "hessid", 0 },
    { TLV_ACCESS_NETWORK_TYPE, "access_network_type", 0 },
    { TLV_FREQ_LIST, "freq_list", 0 },
    { TLV_UPDATE_CONFIG, "update_config", 0 },
    { TLV_P2P_DISABLED, "p2p_disabled", 0 },
    { TLV_MLD_FORCE_SINGLE_LINK, "mld_force_single_link", 0 },
    { TLV_MLD_CONNECT_BAND_PREF, "mld_connect_band_pref", 0 },
};

struct tlv_to_config_name* find_wpas_global_config_name(int tlv_id) {
    int i;
    for (i = 0; i < sizeof(wpas_global_maps)/sizeof(struct tlv_to_config_name); i++) {
        if (tlv_id == wpas_global_maps[i].tlv_id) {
            return &wpas_global_maps[i];
        }
    }
    return NULL;
}

struct tlv_to_config_name* find_generic_tlv_config(int tlv_id, struct tlv_to_config_name* arr, int arr_size) {
    int i;
    for (i = 0; i < arr_size; i++) {
        if (tlv_id == (arr + i)->tlv_id) {
            return (arr + i);
        }
    }
    return NULL;
}

/* Basic */
static int get_control_app_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int start_loopback_server(struct packet_wrapper *req, struct packet_wrapper *resp);
static int stop_loop_back_server_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int send_loopback_data_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int stop_loopback_data_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int create_bridge_network_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int assign_static_ip_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int get_mac_addr_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int get_ip_addr_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int reset_device_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int start_dhcp_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int stop_dhcp_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int get_wsc_pin_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int get_wsc_cred_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int send_arp_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
/* AP */
static int stop_ap_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int configure_ap_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int start_ap_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int send_ap_disconnect_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_ap_parameter_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int send_ap_btm_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int trigger_ap_channel_switch(struct packet_wrapper *req, struct packet_wrapper *resp);
static int start_wps_ap_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int configure_ap_wsc_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int rekey_ap_gtk_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_ap_mcs_rates_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_ap_hw_offload_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
/* STA */
static int stop_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int configure_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int associate_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int start_up_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int send_sta_disconnect_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int send_sta_reconnect_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int send_sta_btm_query_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int send_sta_anqp_query_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int sta_scan_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_parameter_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_hs2_associate_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int sta_add_credential_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_install_ppsmo_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_phy_mode_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_driver_param_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_channel_width_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_power_save_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int start_wps_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int send_sta_icon_req_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int enable_wsc_sta_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_inject_start_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_inject_frame_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_sta_inject_stop_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int switch_sta_link_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int switch_sta_link_tp_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
/* P2P */
static int start_up_p2p_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int p2p_find_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int p2p_listen_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int add_p2p_group_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int stop_p2p_group_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int p2p_start_wps_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int p2p_connect_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int get_p2p_intent_value_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int p2p_invite_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_p2p_serv_disc_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int set_p2p_ext_listen_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
/* Sniffer */
static int sniffer_start_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int sniffer_stop_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int sniffer_filter_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int sniffer_upload_file_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
/* TG (Traffic Generator) */
static int start_tg_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int stop_tg_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int get_tg_stats_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
static int tg_time_sync_tp_handler(struct packet_wrapper *req, struct packet_wrapper *resp);
#endif // __INDIGO_API_CALLBACK
