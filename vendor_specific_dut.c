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
#include <stdarg.h>
#include <stdlib.h>
#include <unistd.h>

#include "vendor_specific.h"
#include "utils.h"
#include "wpa_ctrl.h"

#ifdef HOSTAPD_SUPPORT_MBSSID_WAR
extern int use_openwrt_wpad;
#endif

#if defined(_OPENWRT_)
int detect_number_radio() {
    FILE *fp;
    char buffer[BUFFER_LEN];
    int number_radio = 0;

    fp = popen("iw dev", "r");
    if (fp) {
        while (fgets(buffer, sizeof(buffer), fp) != NULL) {
            if (strstr(buffer, "phy#0") || strstr(buffer, "phy#1") || strstr(buffer, "phy#2"))
                number_radio += 1;
        }
        pclose(fp);
    }

    return number_radio;
}
#endif

void interfaces_init() {
#if defined(_OPENWRT_) && !defined(_WTS_OPENWRT_)
    char buffer[BUFFER_LEN];
    char mac_addr[S_BUFFER_LEN];
    int number_radio = 0;
    char phy_name[16];

    number_radio = detect_number_radio();

    memset(buffer, 0, sizeof(buffer));
    if (number_radio == 1)
        sprintf(phy_name, WIFI7_PHY_INTERFACE);
    else
        sprintf(phy_name, "phy1");
    sprintf(buffer, "iw phy %s interface add ath1 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    sprintf(buffer, "iw phy %s interface add ath11 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    if (number_radio != 1)
        sprintf(phy_name, "phy0");
    sprintf(buffer, "iw phy %s interface add ath0 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    sprintf(buffer, "iw phy %s interface add ath01 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    if (number_radio == 1 || number_radio == 3) {
        if (number_radio != 1)
            sprintf(phy_name, "phy2");
        sprintf(buffer, "iw phy %s interface add ath2 type __ap >/dev/null 2>/dev/null", phy_name);
        system(buffer);
        sprintf(buffer, "iw phy %s interface add ath21 type __ap >/dev/null 2>/dev/null", phy_name);
        system(buffer);
    }

    memset(mac_addr, 0, sizeof(mac_addr));
    get_mac_address(mac_addr, sizeof(mac_addr), "ath1");
    control_interface("ath1", "down");
    mac_addr[16] = (char)'0';
    set_mac_address("ath1", mac_addr);

    control_interface("ath11", "down");
    mac_addr[16] = (char)'1';
    set_mac_address("ath11", mac_addr);

    memset(mac_addr, 0, sizeof(mac_addr));
    get_mac_address(mac_addr, sizeof(mac_addr), "ath0");
    control_interface("ath0", "down");
    if (number_radio == 1)
        mac_addr[16] = (char)'4';
    else
        mac_addr[16] = (char)'0';
    set_mac_address("ath0", mac_addr);

    control_interface("ath01", "down");
    if (number_radio == 1)
        mac_addr[16] = (char)'5';
    else
        mac_addr[16] = (char)'1';
    set_mac_address("ath01", mac_addr);

    if (number_radio == 1 || number_radio == 3) {
        memset(mac_addr, 0, sizeof(mac_addr));
        get_mac_address(mac_addr, sizeof(mac_addr), "ath2");
        control_interface("ath2", "down");
        mac_addr[16] = (char)'8';
        set_mac_address("ath2", mac_addr);

        control_interface("ath21", "down");
        mac_addr[16] = (char)'9';
        set_mac_address("ath21", mac_addr);
    }
    sleep(1);
#endif
}
/* Be invoked when start controlApp */
void vendor_init() {
#if defined(_OPENWRT_) && !defined(_WTS_OPENWRT_)
    char buffer[BUFFER_LEN];
    char mac_addr[S_BUFFER_LEN];

    /* Vendor: add codes to let ControlApp have full control of hostapd */
    /* Avoid hostapd being invoked by procd */
    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "/etc/init.d/wpad stop >/dev/null 2>/dev/null");
    system(buffer);

    interfaces_init();
#if HOSTAPD_SUPPORT_MBSSID
#ifdef HOSTAPD_SUPPORT_MBSSID_WAR
        system("cp /overlay/hostapd /usr/sbin/hostapd");
        use_openwrt_wpad = 0;
#endif
#endif
#endif
}

/* Be invoked when terminate controlApp */
void vendor_deinit() {
    char buffer[S_BUFFER_LEN];
    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", get_hapd_exec_file());
    system(buffer);
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", get_wpas_exec_file());
    system(buffer);
}

/* Called by reset_device_hander() */
void vendor_device_reset() {
#ifdef _WTS_OPENWRT_
    char buffer[S_BUFFER_LEN];

    /* Reset the country code */
    snprintf(buffer, sizeof(buffer), "uci -q delete wireless.wifi0.country");
    system(buffer);

    snprintf(buffer, sizeof(buffer), "uci -q delete wireless.wifi1.country");
    system(buffer);
#endif
#if HOSTAPD_SUPPORT_MBSSID
    /* interfaces may be destroyed by hostapd after done the MBSSID testing */
    interfaces_init();
#ifdef HOSTAPD_SUPPORT_MBSSID_WAR
    if (use_openwrt_wpad > 0) {
        system("cp /overlay/hostapd /usr/sbin/hostapd");
        use_openwrt_wpad = 0;
    }
#endif
#endif
}

#ifdef _OPENWRT_
void openwrt_apply_radio_config(void) {
    char buffer[S_BUFFER_LEN];

#ifdef _WTS_OPENWRT_
    // Apply radio configurations
    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "%s -g /var/run/hostapd/global -B -P /var/run/hostapd-global.pid",
        get_hapd_full_exec_path());
    system(buffer);
    sleep(1);
    system("wifi down >/dev/null 2>/dev/null");
    sleep(2);
    system("wifi up >/dev/null 2>/dev/null");
    sleep(3);

    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", get_hapd_exec_file());
    system(buffer);
    sleep(2);
#endif
}
#endif

/* Called by configure_ap_handler() */
void configure_ap_enable_mbssid() {
#ifdef _WTS_OPENWRT_
    /*
     * the following uci commands need to reboot openwrt
     *    so it can not be configured by controlApp
     * 
     * Manually enable MBSSID on OpenWRT when need to test MBSSID
     * 
    system("uci set wireless.qcawifi=qcawifi");
    system("uci set wireless.qcawifi.mbss_ie_enable=1");
    system("uci commit");
    */
#elif defined(_OPENWRT_)
#ifdef HOSTAPD_SUPPORT_MBSSID_WAR
    system("cp /rom/usr/sbin/wpad /usr/sbin/hostapd");
    use_openwrt_wpad = 1;
#endif
#endif
}

void configure_ap_radio_params(char *band, char *country, int channel, int chwidth) {
#ifdef _WTS_OPENWRT
char buffer[S_BUFFER_LEN], wifi_name[16];

    if (!strncmp(band, "a", 1)) {
        snprintf(wifi_name, sizeof(wifi_name), "wifi0");
    } else {
        snprintf(wifi_name, sizeof(wifi_name), "wifi1");
    }

    if (strlen(country) > 0) {
        snprintf(buffer, sizeof(buffer), "uci set wireless.%s.country=\'%s\'", wifi_name, country);
        system(buffer);
    }

    snprintf(buffer, sizeof(buffer), "uci set wireless.%s.channel=\'%d\'", wifi_name, channel);
    system(buffer);

    if (!strncmp(band, "a", 1)) {
        if (channel == 165) { // Force 20M for CH 165
            snprintf(buffer, sizeof(buffer), "uci set wireless.wifi0.htmode=\'HT20\'");
        } else if (chwidth == 2) { // 160M test cases only
            snprintf(buffer, sizeof(buffer), "uci set wireless.wifi0.htmode=\'HT160\'");
        } else if (chwidth == 0) { // 11N only
            snprintf(buffer, sizeof(buffer), "uci set wireless.wifi0.htmode=\'HT40\'");
        } else { // 11AC or 11AX
            snprintf(buffer, sizeof(buffer), "uci set wireless.wifi0.htmode=\'HT80\'");
        }
        system(buffer);
    }

    system("uci commit");
#endif
}

/* void (*callback_fn)(void *), callback of active wlans iterator
 *
 * Called by start_ap_handler() after invoking hostapd
 */
void start_ap_set_wlan_params(void *if_info) {
    char buffer[S_BUFFER_LEN];
    struct interface_info *wlan = (struct interface_info *) if_info;

    memset(buffer, 0, sizeof(buffer));
#ifdef _WTS_OPENWRT_
    /* Workaround: openwrt has IOT issue with intel AX210 AX mode */
    sprintf(buffer, "cfg80211tool %s he_ul_ofdma 0", wlan->ifname);
    system(buffer);
    /* Avoid target assert during channel switch */
    sprintf(buffer, "cfg80211tool %s he_ul_mimo 0", wlan->ifname);
    system(buffer);
    sprintf(buffer, "cfg80211tool %s twt_responder 0", wlan->ifname);
    system(buffer);
#endif
    printf("set_wlan_params: %s\n", buffer);
}

/* Return addr of P2P-device if there is no GO or client interface */
int get_p2p_mac_addr(char *mac_addr, size_t size) {
    FILE *fp;
    char buffer[S_BUFFER_LEN], *ptr, addr[32];
    int error = 1, match = 0;

    fp = popen("iw dev", "r");
    if (fp) {
        while (fgets(buffer, sizeof(buffer), fp) != NULL) {
            ptr = strstr(buffer, "addr");
            if (ptr != NULL) {
                sscanf(ptr, "%*s %s", addr);
                while (fgets(buffer, sizeof(buffer), fp) != NULL) {
                    ptr = strstr(buffer, "type");
                    if (ptr != NULL) {
                        ptr += 5;
                        if (!strncmp(ptr, "P2P-GO", 6) || !strncmp(ptr, "P2P-client", 10)) {
			                snprintf(mac_addr, size, "%s", addr);
                            error = 0;
                            match = 1;
                        } else if (!strncmp(ptr, "P2P-device", 10)) {
			                snprintf(mac_addr, size, "%s", addr);
                            error = 0;
                        }
                        break;
                    }
                }
                if (match)
                    break;
            }
        }
        pclose(fp);
    }

    return error;
}

/* Get the name of P2P Group(GO or Client) interface */
int get_p2p_group_if(char *if_name, size_t size) {
    FILE *fp;
    char buffer[S_BUFFER_LEN], *ptr, name[32];
    int error = 1;

    fp = popen("iw dev", "r");
    if (fp) {
        while (fgets(buffer, sizeof(buffer), fp) != NULL) {
            ptr = strstr(buffer, "Interface");
            if (ptr != NULL) {
                sscanf(ptr, "%*s %s", name);
                while (fgets(buffer, sizeof(buffer), fp) != NULL) {
                    ptr = strstr(buffer, "type");
                    if (ptr != NULL) {
                        ptr += 5;
                        if (!strncmp(ptr, "P2P-GO", 6) || !strncmp(ptr, "P2P-client", 10)) {
			                snprintf(if_name, size, "%s", name);
                            error = 0;
                        }
                        break;
                    }
                }
                if (!error)
                    break;
            }
        }
        pclose(fp);
    }

    return error;
}

/* "iw dev" doesn't show the name of P2P device. The naming rule is based on wpa_supplicant */
int get_p2p_dev_if(char *if_name, size_t size) {
    snprintf(if_name, size, "p2p-dev-%s", get_wireless_interface());

    return 0;
}

/* Append IP range config and start dhcpd */
void start_dhcp_server(char *if_name, char *ip_addr)
{
    char buffer[S_BUFFER_LEN];
    char ip_sub[32], *ptr;
    FILE *fp;

    /* Avoid using system dhcp server service
       snprintf(buffer, sizeof(buffer), "sed -i -e 's/INTERFACESv4=\".*\"/INTERFACESv4=\"%s\"/g' /etc/default/isc-dhcp-server", if_name);
       system(buffer);
       snprintf(buffer, sizeof(buffer), "systemctl restart isc-dhcp-server.service");
       system(buffer);
     */
    /* Sample command from isc-dhcp-server: dhcpd -user dhcpd -group dhcpd -f -4 -pf /run/dhcp-server/dhcpd.pid -cf /etc/dhcp/dhcpd.conf p2p-wlp2s0-0 */

    /* Avoid apparmor check because we manually start dhcpd */
    memset(ip_sub, 0, sizeof(ip_sub));
    ptr = strrchr(ip_addr, '.');
    memcpy(ip_sub, ip_addr, ptr - ip_addr);
    system("cp QT_dhcpd.conf /etc/dhcp/QT_dhcpd.conf");
    fp = fopen("/etc/dhcp/QT_dhcpd.conf", "a");
    if (fp) {
        snprintf(buffer, sizeof(buffer), "\nsubnet %s.0 netmask 255.255.255.0 {\n", ip_sub);
        fputs(buffer, fp);
        snprintf(buffer, sizeof(buffer), "    range %s.50 %s.200;\n", ip_sub, ip_sub);
        fputs(buffer, fp);
        fputs("}\n", fp);
        fclose(fp);
    }
    system("touch /var/lib/dhcp/dhcpd.leases_QT");
    snprintf(buffer, sizeof(buffer), "dhcpd -4 -cf /etc/dhcp/QT_dhcpd.conf -lf /var/lib/dhcp/dhcpd.leases_QT %s", if_name);
    system(buffer);
}

void stop_dhcp_server()
{
    /* system("systemctl stop isc-dhcp-server.service"); */
    system("killall dhcpd 1>/dev/null 2>/dev/null");
}

void start_dhcp_client(char *if_name)
{
    char buffer[S_BUFFER_LEN];

    snprintf(buffer, sizeof(buffer), "dhclient -4 %s &", if_name);
    system(buffer);
}

void stop_dhcp_client()
{
    system("killall dhclient 1>/dev/null 2>/dev/null");
}

wps_setting *p_wps_setting = NULL;
wps_setting customized_wps_settings_ap[AP_SETTING_NUM];
wps_setting customized_wps_settings_sta[STA_SETTING_NUM];

void save_wsc_setting(wps_setting *s, char *entry, int len)
{
    char *p = NULL;

    p = strchr(entry, '\n');
    if (p)
        p++;
    else
        p = entry;

    sscanf(p, "%[^:]:%[^:]:%s", s->wkey, s->value, s->attr);
}

wps_setting* __get_wps_setting(int len, char *buffer, enum wps_device_role role)
{
    char *token = strtok(buffer , ",");
    wps_setting *s = NULL;
    int i = 0;

    if (role == WPS_AP) {
        memset(customized_wps_settings_ap, 0, sizeof(customized_wps_settings_ap));
        p_wps_setting = customized_wps_settings_ap;
        while (token != NULL) {
            s = &p_wps_setting[i++];
            save_wsc_setting(s, token, strlen(token));
            token = strtok(NULL, ",");
        }
    } else {
        memset(customized_wps_settings_sta, 0, sizeof(customized_wps_settings_sta));
        p_wps_setting = customized_wps_settings_sta;
        while (token != NULL) {
            s = &p_wps_setting[i++];
            save_wsc_setting(s, token, strlen(token));
            token = strtok(NULL, ",");
        }
    }
    return p_wps_setting;
}

wps_setting* get_vendor_wps_settings(enum wps_device_role role)
{
    /*
     * Please implement the vendor proprietary function to get WPS OOB and required settings.
     * */
#define WSC_SETTINGS_FILE_AP "/tmp/wsc_settings_APUT"
#define WSC_SETTINGS_FILE_STA "/tmp/wsc_settings_STAUT"
    int len = 0, is_valid = 0;
    char pipebuf[S_BUFFER_LEN];
    char *parameter_ap[] = {"cat", WSC_SETTINGS_FILE_AP, NULL, NULL};
    char *parameter_sta[] = {"cat", WSC_SETTINGS_FILE_STA, NULL, NULL};

    memset(pipebuf, 0, sizeof(pipebuf));
    if (role == WPS_AP) {
        if (0 == access(WSC_SETTINGS_FILE_AP, F_OK)) {
            // use customized ap wsc settings
#ifdef _OPENWRT_
            len = pipe_command(pipebuf, sizeof(pipebuf), "/bin/cat", parameter_ap);
#else
            len = pipe_command(pipebuf, sizeof(pipebuf), "/usr/bin/cat", parameter_ap);
#endif
            if (len) {
                indigo_logger(LOG_LEVEL_INFO, "wsc settings APUT:\n %s", pipebuf);
                return __get_wps_setting(len, pipebuf, WPS_AP);
            } else {
                indigo_logger(LOG_LEVEL_INFO, "wsc settings APUT: no data");
            }
        } else {
            indigo_logger(LOG_LEVEL_ERROR, "APUT: WPS Erorr. Failed to get settings.");
            return NULL;
        }
    } else {
        if (0 == access(WSC_SETTINGS_FILE_STA, F_OK)) {
            // use customized sta wsc settings
            len = pipe_command(pipebuf, sizeof(pipebuf), "/usr/bin/cat", parameter_sta);
            if (len) {
                indigo_logger(LOG_LEVEL_INFO, "wsc settings STAUT:\n %s", pipebuf);
                return __get_wps_setting(len, pipebuf, WPS_STA);
            } else {
                indigo_logger(LOG_LEVEL_INFO, "wsc settings STAUT: no data");
            }
        } else {
            indigo_logger(LOG_LEVEL_ERROR, "STAUT: WPS Erorr. Failed to get settings.");
            return NULL;
        }
    }
}

void get_mld_link_mac(char *mac_addr, size_t size, char *band) {
    FILE *fp;
    char buffer[S_BUFFER_LEN], *ptr, name[32], addr[32];
    char *if_name;
    int band_id, freq;

    memset(mac_addr, 0, size);
    if (strcmp(band, "2.4GHz") == 0)
        band_id = BAND_24GHZ;
    else if (strcmp(band, "5GHz") == 0)
        band_id = BAND_5GHZ;
    else if (strcmp(band, "6GHz") == 0)
        band_id = BAND_6GHZ;
    if_name = get_wireless_interface();

    fp = popen("iw dev", "r");
    if (fp) {
        while (fgets(buffer, sizeof(buffer), fp) != NULL) {
            ptr = strstr(buffer, "Interface");
            if (ptr != NULL) {
                sscanf(ptr, "%*s %s", name);
                if (!strncmp(name, if_name, strlen(if_name))) {
                    /* link 0:
                         addr 00:03:7f:12:66:60
                         channel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz
                         txpower 28.00 dBm
                    */
                    while (fgets(buffer, sizeof(buffer), fp) != NULL) {
                        ptr = strstr(buffer, "link");
                        if (ptr != NULL) {
                            fgets(buffer, sizeof(buffer), fp);
                            sscanf(buffer, "%*s %s", addr);
                            fgets(buffer, sizeof(buffer), fp);
                            ptr = strchr(buffer, '(');
                            sscanf(ptr+1, "%d", &freq);
                            if (verify_band_from_freq(freq, band_id) == 0) {
                                snprintf(mac_addr, size, "%s", addr);
                                break;
                            }
                        }
                    }
                    if (mac_addr[0])
                        break;
                }
            }
        }
        pclose(fp);
    }

    return;
}

int get_sta_mld_link_mac(char *mac_addr, size_t size, char *band)
{
    struct wpa_ctrl *w = NULL;
    char cmd[64], response[L_BUFFER_LEN], connected_freq[S_BUFFER_LEN], bss_cmd[64];
    size_t resp_len;
    struct { int freq; char ap_addr[32]; char sta_addr[32]; } links[4];
    int link_count = 0, cur_link = -1, band_id = 0, i;
    char *p, *nl;
    int ret = -1;

    indigo_logger(LOG_LEVEL_INFO, "%s: band=%s", __func__, band);

    if (strcmp(band, "2.4GHz") == 0)
        band_id = BAND_24GHZ;
    else if (strcmp(band, "5GHz") == 0)
        band_id = BAND_5GHZ;
    else if (strcmp(band, "6GHz") == 0)
        band_id = BAND_6GHZ;
    else {
        indigo_logger(LOG_LEVEL_ERROR, "%s: unknown band %s", __func__, band);
        return -1;
    }

    w = wpa_ctrl_open(get_wpas_ctrl_path());
    if (!w) {
        indigo_logger(LOG_LEVEL_ERROR, "%s: failed to connect to wpa_supplicant", __func__);
        return -1;
    }

    snprintf(cmd, sizeof(cmd), "MLO_STATUS");
    resp_len = sizeof(response) - 1;
    memset(response, 0, sizeof(response));
    wpa_ctrl_request(w, cmd, strlen(cmd), response, &resp_len, NULL);
    indigo_logger(LOG_LEVEL_DEBUG, "%s: MLO_STATUS response: %s", __func__, response);

    memset(links, 0, sizeof(links));
    p = response;
    while (p && *p) {
        nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        if (strncmp(p, "link_id=", 8) == 0) {
            cur_link = (link_count < 4) ? link_count++ : -1;
        } else if (cur_link >= 0 && strncmp(p, "freq=", 5) == 0) {
            links[cur_link].freq = atoi(p + 5);
        } else if (cur_link >= 0 && strncmp(p, "ap_link_addr=", 13) == 0) {
            snprintf(links[cur_link].ap_addr, sizeof(links[0].ap_addr), "%s", p + 13);
        } else if (cur_link >= 0 && strncmp(p, "sta_link_addr=", 14) == 0) {
            snprintf(links[cur_link].sta_addr, sizeof(links[0].sta_addr), "%s", p + 14);
        }
        if (nl) *nl = '\n';
        p = nl ? nl + 1 : NULL;
    }

    indigo_logger(LOG_LEVEL_DEBUG, "%s: parsed %d links", __func__, link_count);

    /* freq may be 0 for non-primary links; resolve via BSS lookup */
    for (i = 0; i < link_count; i++) {
        if (links[i].freq == 0 && strlen(links[i].ap_addr)) {
            snprintf(bss_cmd, sizeof(bss_cmd), "BSS %s", links[i].ap_addr);
            resp_len = sizeof(response) - 1;
            memset(response, 0, sizeof(response));
            wpa_ctrl_request(w, bss_cmd, strlen(bss_cmd), response, &resp_len, NULL);
            memset(connected_freq, 0, sizeof(connected_freq));
            get_key_value(connected_freq, response, "freq");
            links[i].freq = atoi(connected_freq);
            indigo_logger(LOG_LEVEL_DEBUG, "%s: link[%d] ap=%s freq resolved to %d", __func__, i, links[i].ap_addr, links[i].freq);
        } else {
            indigo_logger(LOG_LEVEL_DEBUG, "%s: link[%d] ap=%s sta=%s freq=%d", __func__, i, links[i].ap_addr, links[i].sta_addr, links[i].freq);
        }
        if (verify_band_from_freq(links[i].freq, band_id) == 0) {
            snprintf(mac_addr, size, "%s", links[i].sta_addr);
            indigo_logger(LOG_LEVEL_INFO, "%s: band=%s matched link[%d] sta_addr=%s", __func__, band, i, mac_addr);
            ret = 0;
            break;
        }
    }

    if (ret != 0)
        indigo_logger(LOG_LEVEL_ERROR, "%s: no link found for band=%s", __func__, band);

    wpa_ctrl_close(w);
    return ret;
}

int switch_mld_active_link(const char *link_mac)
{
    FILE *fp;
    char *if_name = get_wireless_interface();
    char phy_name[16], buffer[S_BUFFER_LEN];
    char addr[32];
    int n;

    phy_name[0] = 0;
    fp = popen("iw dev", "r");
    if (fp) {
        while (fgets(buffer, sizeof(buffer), fp) != NULL) {
            if (strstr(buffer, "phy")) {
                int phy_num;
                if (sscanf(buffer, "phy#%d", &phy_num) == 1)
                    snprintf(phy_name, sizeof(phy_name), "phy%d", phy_num);
                fgets(buffer, sizeof(buffer), fp);
                if (strstr(buffer, if_name))
                    break;
            }
        }
        pclose(fp);
    }

    if (phy_name[0] == 0) {
        indigo_logger(LOG_LEVEL_ERROR, "Can not find correct PHY name");
        return -1;
    }

    unsigned int req_link;
    if (link_mac && link_mac[0] != '\0') {
        /* Find which link-N has the given MAC address */
        int found = -1;
        for (n = 0; n < 8; n++) {
            snprintf(buffer, sizeof(buffer),
                     "cat /sys/kernel/debug/ieee80211/%s/netdev:%s/link-%d/addr 2>/dev/null",
                     phy_name, if_name, n);
            fp = popen(buffer, "r");
            if (!fp)
                continue;
            memset(addr, 0, sizeof(addr));
            if (fgets(addr, sizeof(addr), fp)) {
                /* strip trailing newline */
                addr[strcspn(addr, "\n")] = '\0';
                if (strcasecmp(addr, link_mac) == 0)
                    found = n;
            }
            pclose(fp);
            if (found >= 0)
                break;
        }
        if (found < 0) {
            indigo_logger(LOG_LEVEL_ERROR, "STA link MAC %s not found in debugfs", link_mac);
            return -1;
        }
        req_link = (1u << found);
        indigo_logger(LOG_LEVEL_INFO, "STA switch link: MAC=%s matched link-%d, req_link=0x%x", link_mac, found, req_link);
    } else {
        /* Toggle: switch to whichever valid link is not currently active */
        unsigned int active = 0, valid = 0;
        snprintf(buffer, sizeof(buffer), "cat /sys/kernel/debug/ieee80211/%s/netdev:%s/active_links", phy_name, if_name);
        fp = popen(buffer, "r");
        if (fp) {
            fgets(buffer, sizeof(buffer), fp);
            sscanf(buffer, "%x", &active);
            pclose(fp);
        }
        snprintf(buffer, sizeof(buffer), "cat /sys/kernel/debug/ieee80211/%s/netdev:%s/valid_links", phy_name, if_name);
        fp = popen(buffer, "r");
        if (fp) {
            fgets(buffer, sizeof(buffer), fp);
            sscanf(buffer, "%x", &valid);
            pclose(fp);
        }
        req_link = valid ^ active;
    }

    snprintf(buffer, sizeof(buffer), "echo %x > /sys/kernel/debug/ieee80211/%s/netdev:%s/active_links", req_link, phy_name, if_name);
    indigo_logger(LOG_LEVEL_INFO, "%s", buffer);
    system(buffer);

    return 0;
}

int start_dhcp_client_wait(char *if_name, int max_wait_sec)
{
    char ip_addr[64];
    int waited = 0;

    /* A client left over from a previous test case would race this one */
    stop_dhcp_client();
    reset_interface_ip(if_name);
    control_interface(if_name, "up");
    sleep(2);
    start_dhcp_client(if_name);

    while (waited < max_wait_sec) {
        sleep(DHCP_CLIENT_POLL_INTERVAL);
        waited += DHCP_CLIENT_POLL_INTERVAL;

        memset(ip_addr, 0, sizeof(ip_addr));
        if (find_interface_ip(ip_addr, sizeof(ip_addr), if_name)) {
            indigo_logger(LOG_LEVEL_INFO, "DHCP client leased %s on %s in %d second(s)",
                          ip_addr, if_name, waited);
            return 0;
        }
    }

    indigo_logger(LOG_LEVEL_ERROR, "DHCP client failed to lease an IP address on %s within %d second(s)",
                  if_name, max_wait_sec);
    stop_dhcp_client();

    return -1;
}

void release_dhcp_client(char *if_name)
{
    char buffer[S_BUFFER_LEN];

    /* Nothing to release when no client is running, which leaves the test
       cases that assign a static IP untouched. */
    if (system("pidof dhclient 1>/dev/null 2>/dev/null")) {
        return;
    }

    indigo_logger(LOG_LEVEL_INFO, "Releasing the DHCP lease on %s", if_name);
    snprintf(buffer, sizeof(buffer), "timeout 5 dhclient -4 -r %s 1>/dev/null 2>/dev/null", if_name);
    system(buffer);
    sleep(2);
    stop_dhcp_client();
}
