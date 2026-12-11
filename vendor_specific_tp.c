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
#include <ctype.h>

#include "vendor_specific.h"
#include "utils.h"
#include "wpa_ctrl.h"

#ifdef HOSTAPD_SUPPORT_MBSSID_WAR
extern int use_openwrt_wpad;
#endif

#ifdef _OPENWRT_
extern int number_radio;
#endif

#ifdef _TEST_PLATFORM_
extern struct sta_platform_config sta_hw_config;
const struct sta_driver_ops *sta_drv_ops = NULL;

/* Detect the STA driver from lspci Network Controller description */
const char *desc_platform1 = "Intel Corporation Device 2725";
const char *desc_platform2 = "Qualcomm Device 1101";
const char *desc_platform3 = "Intel Corporation Device 272b";

static void check_platform_default_conf();
static void disable_11be();
static void disable_11ax();
static void reload_driver();

/**
 * Generic platform dependent API implementation 
 */

/* support multiple STA platforms detection */
void detect_sta_vendor() {
    char cmd[S_BUFFER_LEN];
    char buf[S_BUFFER_LEN];
    char *strbuf = NULL, *temp = NULL;
    int len = 0;
    int size = 1;
    FILE *fp;

    snprintf(cmd, sizeof(cmd), "lspci |grep \"Network controller\"");

    fp = popen(cmd, "r");
    if (fp == NULL) {
        return;
    }

    while (fgets(buf, sizeof(buf), fp) != NULL) {
        len = strlen(buf);
        temp = realloc(strbuf, size + len);
        if (temp == NULL) {
            return;
        } else {
            strbuf = temp;
        }
        strcpy(strbuf + size - 1, buf);
        size += len;
    }

    indigo_logger(LOG_LEVEL_INFO, "Device: %s", strbuf);

    if (strbuf && strstr(strbuf, desc_platform1)) {
        sta_drv_ops = &sta_driver_platform1_ops;
        indigo_logger(LOG_LEVEL_INFO, "hook platform handlers for platform 1");

        check_platform_default_conf();
    } else if (strbuf && strstr(strbuf, desc_platform2)) {
        sta_drv_ops = &sta_driver_platform2_ops;
        indigo_logger(LOG_LEVEL_INFO, "hook platform handlers for platform 2");
    } else if (strbuf && strstr(strbuf, desc_platform3)) {
        sta_drv_ops = &sta_driver_platform3_ops;
        indigo_logger(LOG_LEVEL_INFO, "hook platform handlers for platform 3");
        /* set to 11ax mode by default due to STA testbed requirement */
        disable_11be();
        check_platform_default_conf();
    } else {
        /* set to platform 1 by default */
        sta_drv_ops = &sta_driver_platform1_ops;
        indigo_logger(LOG_LEVEL_INFO, 
            "Unable to find any supported drivers, hook the default platform handlers");
    }

    pclose(fp);
    free(strbuf);
}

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
    char phy_name[16];

    number_radio = detect_number_radio();
    /* 1: Wi-Fi 7 MLD, 2: Wi-Fi 6, 3: Wi-Fi 6E */
    memset(buffer, 0, sizeof(buffer));
    if (number_radio == 1)
        sprintf(phy_name, WIFI7_PHY_INTERFACE);
    else
        sprintf(phy_name, "phy1");
    sprintf(buffer, "iw phy %s interface add ath1 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    sprintf(buffer, "iw phy %s interface add ath11 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    sprintf(buffer, "iw phy %s interface add ath12 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    sprintf(buffer, "iw phy %s interface add ath13 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    if (number_radio != 1)
        sprintf(phy_name, "phy0");
    sprintf(buffer, "iw phy %s interface add ath0 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    sprintf(buffer, "iw phy %s interface add ath01 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    sprintf(buffer, "iw phy %s interface add ath02 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    sprintf(buffer, "iw phy %s interface add ath03 type __ap >/dev/null 2>/dev/null", phy_name);
    system(buffer);
    if (number_radio == 1 || number_radio == 3) {
        if (number_radio != 1)
            sprintf(phy_name, "phy2");
        sprintf(buffer, "iw phy %s interface add ath2 type __ap >/dev/null 2>/dev/null", phy_name);
        system(buffer);
        sprintf(buffer, "iw phy %s interface add ath21 type __ap >/dev/null 2>/dev/null", phy_name);
        system(buffer);
        sprintf(buffer, "iw phy %s interface add ath22 type __ap >/dev/null 2>/dev/null", phy_name);
        system(buffer);
        sprintf(buffer, "iw phy %s interface add ath23 type __ap >/dev/null 2>/dev/null", phy_name);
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

    control_interface("ath12", "down");
    mac_addr[16] = (char)'2';
    set_mac_address("ath12", mac_addr);

    control_interface("ath13", "down");
    mac_addr[16] = (char)'3';
    set_mac_address("ath13", mac_addr);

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

    control_interface("ath02", "down");
    if (number_radio == 1)
        mac_addr[16] = (char)'6';
    else
        mac_addr[16] = (char)'2';
    set_mac_address("ath02", mac_addr);

    control_interface("ath03", "down");
    if (number_radio == 1)
        mac_addr[16] = (char)'7';
    else
        mac_addr[16] = (char)'3';
    set_mac_address("ath03", mac_addr);

    if (number_radio == 1 || number_radio == 3) {
        memset(mac_addr, 0, sizeof(mac_addr));
        get_mac_address(mac_addr, sizeof(mac_addr), "ath2");
        control_interface("ath2", "down");
        mac_addr[16] = (char)'8';
        set_mac_address("ath2", mac_addr);

        control_interface("ath21", "down");
        mac_addr[16] = (char)'9';
        set_mac_address("ath21", mac_addr);

        control_interface("ath22", "down");
        mac_addr[16] = (char)'A';
        set_mac_address("ath22", mac_addr);

        control_interface("ath23", "down");
        mac_addr[16] = (char)'B';
        set_mac_address("ath23", mac_addr);
    }
    sleep(1);
#endif
}

void create_sta_interface() {
    char buffer[S_BUFFER_LEN];

    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "iw phy phy0 interface add %s_sta type managed >/dev/null 2>/dev/null", get_wireless_interface());
    system(buffer);
}

void delete_sta_interface() {
    char buffer[S_BUFFER_LEN];

    memset(buffer, 0, sizeof(buffer));
    sprintf(buffer, "iw dev %s_sta del", get_wireless_interface());
    system(buffer);
}

/* Be invoked when start controlApp */
void vendor_init() {
    /* Make sure native hostapd/wpa_supplicant is inactive */
    system("killall hostapd 1>/dev/null 2>/dev/null");
    sleep(1);
    system("killall wpa_supplicant 1>/dev/null 2>/dev/null");
    sleep(1);

#if defined(_OPENWRT_) && !defined(_WTS_OPENWRT_)
    char buffer[BUFFER_LEN];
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
#else
    detect_sta_vendor();
#endif
}

/* Be invoked when terminate controlApp */
void vendor_deinit() {
    char buffer[S_BUFFER_LEN];
    memset(buffer, 0, sizeof(buffer));
    system("killall hostapd >/dev/null 2>/dev/null");
#ifdef _OPENWRT_
    system("killall hostapd-wfa >/dev/null 2>/dev/null");
#endif
    sprintf(buffer, "killall %s 1>/dev/null 2>/dev/null", get_wpas_exec_file());

#ifndef _OPENWRT_
    if (sta_drv_ops && strcmp(sta_drv_ops->name, "platform3") == 0) {
        reload_driver();
    }
#endif
    system(buffer);
}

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

int set_channel_width() {
    int ret = -1;

    if (!sta_hw_config.chwidth_isset) {
        return 0;
    } else {
        if (sta_drv_ops && sta_drv_ops->set_channel_width != NULL) {
            ret = sta_drv_ops->set_channel_width();
        }
    }

    sta_hw_config.chwidth_isset = false;
    return ret;
}

void set_phy_mode() {
    if (!sta_hw_config.phymode_isset) {
        return;
    } else {
        if (sta_drv_ops && sta_drv_ops->set_phy_mode != NULL) {
            sta_drv_ops->set_phy_mode();
        }        
    }

    /* reset the flag for phymode */
    sta_hw_config.phymode_isset = false;
}

/**
 * Platform-dependent implementation for STA platform 1 
 */

struct he_chwidth_config {
    int chwidth;
    char config[32];
};

struct he_chwidth_config he_chwidth_config_list_platform1[] = {
    { CHWIDTH_AUTO, "" },
    { CHWIDTH_20, "003fc200fd09800ecffe00" },
    { CHWIDTH_40, "043fc200fd09800ecffe00" },
    { CHWIDTH_80, "043fc200fd09800ecffe00" },
    { CHWIDTH_80PLUS80, "1c3fc200fd09800ecffe00" },
    { CHWIDTH_160, "0c3fc200fd09800ecffe00" }
};

struct he_chwidth_config he_chwidth_config_list_platform3[] = {
    { CHWIDTH_AUTO, "" },
    { CHWIDTH_20, "063000000d00800000c000" },
    { CHWIDTH_40, "063000000d00800000c000" },
    { CHWIDTH_80, "063000000d00800000c000" },
    { CHWIDTH_80PLUS80, "063000000d00800000c000" }, /* unused */
    { CHWIDTH_160, "0e3000000d00800000c000" }
};

static void check_platform_default_conf() {
    char *fname = "/lib/firmware/iwl-dbg-cfg.ini";
    char buffer[S_BUFFER_LEN];
    FILE *f_ptr = NULL;

    /* create default ini file if it doesn't exist */
    if (access(fname, F_OK) != 0) {
        f_ptr = fopen(fname, "w");
        if (f_ptr == NULL) {
            indigo_logger(LOG_LEVEL_ERROR, "Failed to create %s", fname);
            return;
        }

        memset(buffer, 0, sizeof(buffer));
        snprintf(buffer, sizeof(buffer), "[IWL DEBUG CONFIG DATA]\n");
        fputs(buffer, f_ptr);

        fclose(f_ptr);
    }
}

static void disable_11ax() {
    system("sudo modprobe -r iwlwifi;sudo modprobe iwlwifi disable_11ax=1");
    sleep(1);
}

static void disable_11be() {
    system("sudo modprobe -r iwlwifi;sudo modprobe iwlwifi disable_11be=1");
    indigo_logger(LOG_LEVEL_INFO, "disable 11be");
    sleep(1);
}

static void reload_driver() {
    system("sudo modprobe -r iwlwifi;sudo modprobe iwlwifi");
    indigo_logger(LOG_LEVEL_INFO, "reload driver to default PHY setting");
    sleep(1);
}

static int set_he_channel_width(int chwidth, int is_wifi7) {
    FILE *f_ptr = NULL, *f_tmp_ptr = NULL;
    char *path = "/lib/firmware/iwl-dbg-cfg.ini";
    char *tmp_path = "/lib/firmware/iwl-dbg-cfg-tmp.ini";
    char *he_ie_str = "he_phy_cap=";
    int is_found = 0;
    char buffer[S_BUFFER_LEN];
    struct he_chwidth_config *cw_ptr = NULL;

    f_ptr  = fopen(path, "r");
    f_tmp_ptr = fopen(tmp_path, "w");    

    if (f_ptr == NULL || f_tmp_ptr == NULL) {
        indigo_logger(LOG_LEVEL_ERROR, "Failed to open the files");
        if (f_ptr) {
            fclose(f_ptr);
        }
        if (f_tmp_ptr) {
            fclose(f_tmp_ptr);
        }
        return -1;
    }

    if (is_wifi7 == 1) {
        cw_ptr = he_chwidth_config_list_platform3;
    } else {
        cw_ptr = he_chwidth_config_list_platform1;
    }

    memset(buffer, 0, sizeof(buffer));
    while ((fgets(buffer, S_BUFFER_LEN, f_ptr)) != NULL) {
        if (strstr(buffer, he_ie_str) != NULL) {
            is_found = 1;
            if (chwidth == CHWIDTH_AUTO) {
                indigo_logger(LOG_LEVEL_DEBUG, "clean he_phy_cap setting in auto mode");
                continue;
            } else {
                memset(buffer, 0, sizeof(buffer));
                snprintf(buffer, sizeof(buffer), "%s%s", 
                    he_ie_str, (cw_ptr + chwidth)->config);            
                indigo_logger(LOG_LEVEL_DEBUG, 
                    "replace he_phy_cap setting[%d]:%s\n", chwidth, buffer);
            }
        }

        fputs(buffer, f_tmp_ptr);
    }

    if (is_found == 0 && chwidth != CHWIDTH_AUTO) {
        memset(buffer, 0, sizeof(buffer));
        snprintf(buffer, sizeof(buffer), "%s%s", 
                he_ie_str,(cw_ptr + chwidth)->config);
        indigo_logger(LOG_LEVEL_DEBUG, 
                    "set he_phy_cap setting:%s\n", buffer);        
        fputs(buffer, f_tmp_ptr);
    }

    fclose(f_ptr);
    fclose(f_tmp_ptr);

    /* replace original file with new file */
    remove(path);
    rename(tmp_path, path);

    /* reload the driver */
    if (is_wifi7 == 1) {
        disable_11be();
    } else {
        reload_driver();
    }

    return 0;
}

static int set_channel_width_platform1() {
    int ret = 0;
    if ((sta_hw_config.phymode == PHYMODE_11AXA || 
            sta_hw_config.phymode == PHYMODE_11AXG || 
            sta_hw_config.phymode == PHYMODE_AUTO)) {
        ret = set_he_channel_width(sta_hw_config.chwidth, 0);
    } else if ((sta_hw_config.chwidth == CHWIDTH_20 &&
        (sta_hw_config.phymode == PHYMODE_11BGN || sta_hw_config.phymode == PHYMODE_11NA))) {
        ret = insert_wpa_network_config("disable_ht40=1\n");
    }

    return ret;
}

static void set_phy_mode_platform1() {
    if (sta_hw_config.phymode == PHYMODE_11BGN || sta_hw_config.phymode == PHYMODE_11AC) {
        disable_11ax();
    } else if (sta_hw_config.phymode == PHYMODE_11BG || sta_hw_config.phymode == PHYMODE_11A) {
        insert_wpa_network_config("disable_ht=1\n");
        disable_11ax();
    } else if (sta_hw_config.phymode == PHYMODE_11NA) {
        insert_wpa_network_config("disable_vht=1\n");
        disable_11ax();
    } else if (sta_hw_config.phymode == PHYMODE_11AXG || 
        sta_hw_config.phymode == PHYMODE_11AXA || sta_hw_config.phymode == PHYMODE_AUTO) {
        reload_driver();
    }
}


/**
 * Platform-dependent implementation for STA platform 2
 */

static int set_channel_width_platform2() {
    int ret = 0;
    if ((sta_hw_config.phymode == PHYMODE_11AXA || 
            sta_hw_config.phymode == PHYMODE_11AXG || 
            sta_hw_config.phymode == PHYMODE_AUTO)) {
        /* HE channel width setting */
    } else if ((sta_hw_config.chwidth == CHWIDTH_20 &&
        (sta_hw_config.phymode == PHYMODE_11BGN || sta_hw_config.phymode == PHYMODE_11NA))) {
        ret = insert_wpa_network_config("disable_ht40=1\n");
    }

    return ret;
}

static void set_phy_mode_platform2() {
    if (sta_hw_config.phymode == PHYMODE_11BGN || sta_hw_config.phymode == PHYMODE_11AC) {
        /* disable HE */
    } else if (sta_hw_config.phymode == PHYMODE_11BG || sta_hw_config.phymode == PHYMODE_11A) {
        insert_wpa_network_config("disable_ht=1\n");
    } else if (sta_hw_config.phymode == PHYMODE_11NA) {
        insert_wpa_network_config("disable_vht=1\n");
    } else if (sta_hw_config.phymode == PHYMODE_11AXG || 
        sta_hw_config.phymode == PHYMODE_11AXA || sta_hw_config.phymode == PHYMODE_AUTO) {
        /* reset to HE */
    }
}

/**
 * Platform-dependent implementation for STA platform 3
 */
static int set_channel_width_platform3() {
    int ret = 0;

    if ((sta_hw_config.chwidth == CHWIDTH_20 &&
        (sta_hw_config.phymode == PHYMODE_11BG || sta_hw_config.phymode == PHYMODE_11NA))) {
        ret = insert_wpa_network_config("disable_ht40=1\n");
    } else if ((sta_hw_config.phymode == PHYMODE_11AXG || sta_hw_config.phymode == PHYMODE_11AXA ||
         sta_hw_config.phymode == PHYMODE_AUTO ||sta_hw_config.phymode == PHYMODE_11AX)) {
        ret = set_he_channel_width(sta_hw_config.chwidth, 1);        
    }

    return ret;
}

static void set_phy_mode_platform3() {
    if (sta_hw_config.phymode == PHYMODE_11BGN || sta_hw_config.phymode == PHYMODE_11AC) {
        disable_11ax();
    } else if (sta_hw_config.phymode == PHYMODE_11AXG || 
        sta_hw_config.phymode == PHYMODE_11AXA || sta_hw_config.phymode == PHYMODE_11AX) {
        disable_11be();
    } else if (sta_hw_config.phymode == PHYMODE_11BG || sta_hw_config.phymode == PHYMODE_11A) {
        insert_wpa_network_config("disable_ht=1\n");
        disable_11ax();
    } else if (sta_hw_config.phymode == PHYMODE_11NA) {
        insert_wpa_network_config("disable_vht=1\n");
        disable_11ax();
    } else if (sta_hw_config.phymode == PHYMODE_11BE) {
        /* reset default setting to enable 11be */
        reload_driver();
    } else if (sta_hw_config.phymode == PHYMODE_AUTO) {
        /* set the default mode to 11ax mode */
        disable_11be();
    }
}

const struct sta_driver_ops sta_driver_platform1_ops = {
	.name			        = "platform1",
	.set_channel_width      = set_channel_width_platform1,
	.set_phy_mode           = set_phy_mode_platform1,    
};


const struct sta_driver_ops sta_driver_platform2_ops = {
	.name			        = "platform2",
	.set_channel_width      = set_channel_width_platform2,
	.set_phy_mode           = set_phy_mode_platform2,
};

const struct sta_driver_ops sta_driver_platform3_ops = {
	.name			        = "platform3",
	.set_channel_width      = set_channel_width_platform3,
	.set_phy_mode           = set_phy_mode_platform3,
};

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

/* Get the name of Monitor interface */
void get_monitor_if(char *if_name, size_t size) {
    FILE *fp;
    char buffer[S_BUFFER_LEN], *ptr, name[32];
    int found = 0, phy_id = 0;

    fp = popen("iw dev", "r");
    if (fp) {
        while (fgets(buffer, sizeof(buffer), fp) != NULL) {
            /* get phy interface ID */
            ptr = strstr(buffer, "phy#");
            if (ptr != NULL) {
                while (*ptr != '\0') {
                    if (isdigit(*ptr)) {
                        phy_id = phy_id * 10 + (*ptr - '0');
                    }
                    ptr++;
                }
            }

            ptr = strstr(buffer, "Interface");
            if (ptr != NULL) {
                sscanf(ptr, "%*s %s", name);
                while (fgets(buffer, sizeof(buffer), fp) != NULL) {
                    ptr = strstr(buffer, "type");
                    if (ptr != NULL) {
                        ptr += 5;
                        if (!strncmp(ptr, "monitor", 7)) {
			                snprintf(if_name, size, "%s", name);
                            found = 1;
                        }
                        break;
                    }
                }
                if (found)
                    break;
            }
        }
        pclose(fp);
    }
    /* If monitor interface is not found, create one */
    if (!found) {
        indigo_logger(LOG_LEVEL_INFO, "cannot find monitor interface and create one for STA Injector");
        snprintf(if_name, size, "%s", MONITOR_INTERFACE_DEFAULT);
        memset(buffer, 0, sizeof(buffer));

        sprintf(buffer, "iw phy phy%d interface add %s type monitor >/dev/null 2>/dev/null", phy_id, if_name);
        system(buffer);
        indigo_logger(LOG_LEVEL_INFO, "cmd: %s", buffer);
        sleep(1);
        control_interface(if_name, "up");
    }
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

void start_dhcp_server_pool(char *if_name, char *pool_start, char *pool_end)
{
    char buffer[S_BUFFER_LEN];
    char ip_sub[32], *ptr;
    FILE *fp;

    memset(ip_sub, 0, sizeof(ip_sub));
    ptr = strrchr(pool_start, '.');
    if (ptr == NULL) {
        indigo_logger(LOG_LEVEL_ERROR, "Invalid DHCP pool start address: %s", pool_start);
        return;
    }
    memcpy(ip_sub, pool_start, ptr - pool_start);

    /* Avoid apparmor check because we manually start dhcpd */
    system("cp QT_dhcpd.conf /etc/dhcp/QT_dhcpd.conf");
    fp = fopen("/etc/dhcp/QT_dhcpd.conf", "a");
    if (fp) {
        snprintf(buffer, sizeof(buffer), "\nsubnet %s.0 netmask 255.255.255.0 {\n", ip_sub);
        fputs(buffer, fp);
        snprintf(buffer, sizeof(buffer), "    range %s %s;\n", pool_start, pool_end);
        fputs(buffer, fp);
        fputs("}\n", fp);
        fclose(fp);
    }
    system("touch /var/lib/dhcp/dhcpd.leases_QT");
    indigo_logger(LOG_LEVEL_INFO, "Start dhcpd on %s with DHCP pool %s - %s",
                  if_name, pool_start, pool_end);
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

wps_setting wps_settings_ap[GROUP_NUM][AP_SETTING_NUM] = {
    {
        /*
        * WPS OOB required. (Not-Configured OOB state)
        * */
        { WPS_OOB_SSID, "Openwrt-WPS-tp", WPS_OOB_ONLY }, /* ap broadcasts ssid */
        { WPS_OOB_AUTH_TYPE, "WPA-PSK", WPS_OOB_ONLY }, /* authentication type */
        { WPS_OOB_ENC_TYPE, "CCMP", WPS_OOB_ONLY }, /* encryption type */
        { WPS_OOB_WPA_VER, "2", WPS_OOB_ONLY }, /* wpa version. 1: wpa, 2: wpa2 */
        { WPS_OOB_PSK, "1qaz2wsx", WPS_OOB_ONLY }, /* passphrass */
        { WPS_OOB_STATE, WPS_OOB_NOT_CONFIGURED, WPS_OOB_ONLY }, /* wps oob state */
        /*
        * General
        * */
        { WPS_OOB_AP_PIN, "12345670", WPS_COMMON }, /* wps ap pin */
        { WPS_CONFIG, SUPPORTED_CONF_METHOD_AP, WPS_COMMON }, /* config methods */
        { WPS_DEV_NAME, "Openwrt Wireless AP", WPS_COMMON }, /* device name  */
        { WPS_DEV_TYPE, "6-0050F204-1", WPS_COMMON }, /* primary device type */
        { WPS_MANUFACTURER, "OpenwrtProject.org", WPS_COMMON }, /* manufacturer */
        { WPS_MODEL_NAME, "Openwrt Wireless AP", WPS_COMMON }, /* model name */
        { WPS_MODEL_NUMBER, "Openwrt Wireless AP-001", WPS_COMMON }, /* model number */
        { WPS_SERIAL_NUMBER, "OA14998888", WPS_COMMON }, /* serial number */
    },
    {
        /*
        * WPS OOB required. (Not-Configured OOB state) - Test purpose for WPS IE fragmentation.
        * */
        { WPS_OOB_SSID, "Openwrt-WPS-tp", WPS_OOB_ONLY }, /* ap broadcasts ssid */
        { WPS_OOB_AUTH_TYPE, "WPA-PSK", WPS_OOB_ONLY }, /* authentication type */
        { WPS_OOB_ENC_TYPE, "CCMP", WPS_OOB_ONLY }, /* encryption type */
        { WPS_OOB_WPA_VER, "2", WPS_OOB_ONLY }, /* wpa version. 1: wpa, 2: wpa2 */
        { WPS_OOB_PSK, "1qaz2wsx", WPS_OOB_ONLY }, /* passphrass */
        { WPS_OOB_STATE, WPS_OOB_NOT_CONFIGURED, WPS_OOB_ONLY }, /* wps oob state */
        /*
        * General
        * */
        { WPS_OOB_AP_PIN, "12345670", WPS_COMMON }, /* wps ap pin */
        { WPS_CONFIG, SUPPORTED_CONF_METHOD_AP, WPS_COMMON }, /* config methods */
        { WPS_DEV_NAME, "1234567890abcdef1234567890abcdef", WPS_COMMON }, /* device name  */
        { WPS_DEV_TYPE, "6-0050F204-1", WPS_COMMON }, /* primary device type */
        { WPS_MANUFACTURER, "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", WPS_COMMON }, /* manufacturer */
        { WPS_MODEL_NAME, "1234567890abcdef1234567890abcdef", WPS_COMMON }, /* model name */
        { WPS_MODEL_NUMBER, "1234567890abcdef1234567890abcdef", WPS_COMMON }, /* model number */
        { WPS_SERIAL_NUMBER, "1234567890abcdef1234567890abcdef", WPS_COMMON }, /* serial number */
    },
    {
        /*
        * WPS OOB required. (Configured OOB state)
        * */
        { WPS_OOB_SSID, "Openwrt-WPS-tp", WPS_OOB_ONLY }, /* ap broadcasts ssid */
        { WPS_OOB_AUTH_TYPE, "WPA-PSK", WPS_OOB_ONLY }, /* authentication type */
        { WPS_OOB_ENC_TYPE, "CCMP", WPS_OOB_ONLY }, /* encryption type */
        { WPS_OOB_WPA_VER, "2", WPS_OOB_ONLY }, /* wpa version. 1: wpa, 2: wpa2 */
        { WPS_OOB_PSK, "1qaz2wsx", WPS_OOB_ONLY }, /* passphrass */
        { WPS_OOB_STATE, WPS_OOB_CONFIGURED, WPS_OOB_ONLY }, /* wps oob state */
        /*
        * General
        * */
        { WPS_OOB_AP_PIN, "12345670", WPS_COMMON }, /* wps ap pin */
        { WPS_CONFIG, SUPPORTED_CONF_METHOD_AP, WPS_COMMON }, /* config methods */
        { WPS_DEV_NAME, "Openwrt Wireless AP", WPS_COMMON }, /* device name  */
        { WPS_DEV_TYPE, "6-0050F204-1", WPS_COMMON }, /* primary device type */
        { WPS_MANUFACTURER, "OpenwrtProject.org", WPS_COMMON }, /* manufacturer */
        { WPS_MODEL_NAME, "Openwrt Wireless AP", WPS_COMMON }, /* model name */
        { WPS_MODEL_NUMBER, "Openwrt Wireless AP-001", WPS_COMMON }, /* model number */
        { WPS_SERIAL_NUMBER, "OA14998888", WPS_COMMON }, /* serial number */
    },
};

wps_setting wps_settings_sta[GROUP_NUM][STA_SETTING_NUM] = {
    {
        /*
        * General
        * */
        { WPS_CONFIG, SUPPORTED_CONF_METHOD_STA, WPS_COMMON }, /* config methods */
        { WPS_DEV_NAME, "Intel Wireless STA", WPS_COMMON }, /* device name  */
        { WPS_MANUFACTURER, "Intel.com", WPS_COMMON }, /* manufacturer */
        { WPS_MODEL_NAME, "Intel Wireless STA", WPS_COMMON }, /* model name */
        { WPS_MODEL_NUMBER, "Intel Wireless STA-001", WPS_COMMON }, /* model number */
        { WPS_SERIAL_NUMBER, "STA-001", WPS_COMMON }, /* serial number */
    },
    {
        /*
        * Test purpose for WPS IE fragmentation.
        * */
        { WPS_CONFIG, SUPPORTED_CONF_METHOD_STA, WPS_COMMON }, /* config methods */
        { WPS_DEV_NAME, "1234567890abcdef1234567890abcdef", WPS_COMMON }, /* device name  */
        { WPS_MANUFACTURER, "1234567890abcdef1234567890abcdef1234567890abcdef1234567890", WPS_COMMON }, /* manufacturer */
        { WPS_MODEL_NAME, "1234567890abcdef1234567890abcdef", WPS_COMMON }, /* model name */
        { WPS_MODEL_NUMBER, "1234567890abcdef1234567890abcdef", WPS_COMMON }, /* model number */
        { WPS_SERIAL_NUMBER, "001", WPS_COMMON }, /* serial number */
    },
    {
        {0}
    }
};

wps_setting* get_vendor_wps_settings(enum wps_device_role role)
{
    if (role == WPS_AP)
        return wps_settings_ap[0];
    else
        return wps_settings_sta[0];
}

wps_setting* get_vendor_wps_settings_for_ie_frag_test(enum wps_device_role role)
{
    /*
    * Test purpose to enlarge wps ie payload and perform wps ie fragmentation automatically.
    * */

    if (role == WPS_AP)
        return wps_settings_ap[1];
    else if (role == WPS_STA)
        return wps_settings_sta[1];
    else
        return NULL;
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
        indigo_logger(LOG_LEVEL_INFO, "STA testbed switch link: MAC=%s matched link-%d, req_link=0x%x", link_mac, found, req_link);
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

void disable_hw_offload()
{
#ifdef _OPENWRT_
    system("echo 1 > /sys/kernel/debug/ecm/front_end_ipv4_stop 2>/dev/null");
    system("echo 1 > /sys/kernel/debug/ecm/ecm_db/defunct_all 2>/dev/null");
#else
    indigo_logger(LOG_LEVEL_DEBUG,
        "HW offload control not supported on this platform, skip disable");
#endif
}

void enable_hw_offload()
{
#ifdef _OPENWRT_
    system("echo 0 > /sys/kernel/debug/ecm/ecm_db/defunct_all 2>/dev/null");
    system("echo 0 > /sys/kernel/debug/ecm/front_end_ipv4_stop 2>/dev/null");
#else
    indigo_logger(LOG_LEVEL_DEBUG,
        "HW offload control not supported on this platform, skip enable");
#endif
}

#endif /* _TEST_PLATFORM_ */
