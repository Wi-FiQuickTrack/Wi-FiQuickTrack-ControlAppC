/* Copyright (c) 2020 Wi-Fi Alliance                                                */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "indigo_api.h"
#include "vendor_specific.h"
#include "utils.h"
#include "tg_iperf.h"

extern struct sockaddr_in *tool_addr;

#define TG_MAX_INSTANCES    32
#define TG_ROLE_SERVER      "server"
#define TG_ROLE_CLIENT      "client"
#define TG_LOG_TAG_MAX      32

struct tg_instance {
    int   in_use;
    char  role[16];             /* "server" or "client"            */
    char  srv_port[16];         /* identifies the stream           */
    pid_t pid;
    char  log[S_BUFFER_LEN];
    char  pidfile[S_BUFFER_LEN];
};

static struct tg_instance tg_table[TG_MAX_INSTANCES];

#define TG_REQUIRED_IPERF_PREFIX "2.2."

static const char *tg_iperf_candidates[] = {
    TG_EXEC_FILE_IPERF2,            /* PATH; the convention is that this is 2.2.x */
    "/usr/local/sbin/iperf",
    "/usr/bin/iperf",
    "/usr/local/bin/iperf",
    "/bin/iperf",
};

static char tg_iperf_path[S_BUFFER_LEN];
static char tg_iperf_ver[32];
static int  tg_iperf_resolved = 0;      /* 0 = not probed, 1 = found */

/* "iperf version 2.2.1 (4 Nov 2024) pthreads" -> "2.2.1" */
static int tg_probe_iperf(const char *path, char *ver, size_t verlen)
{
    char cmd[S_BUFFER_LEN], line[BUFFER_LEN];
    FILE *fp;
    int ok = 0;

    snprintf(cmd, sizeof(cmd), "%s --version 2>&1", path);
    fp = popen(cmd, "r");
    if (!fp)
        return 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *v = strstr(line, "iperf version ");
        if (v) {
            if (sscanf(v + 14, "%31s", ver) == 1) ok = 1;
            break;
        }
    }
    pclose(fp);
    (void)verlen;
    return ok;
}

/* Returns the 2.2.x binary path, or NULL when none is available. */
static const char *tg_resolve_iperf(void)
{
    unsigned int i;
    char ver[32];

    if (tg_iperf_resolved == 1)
        return tg_iperf_path;

    for (i = 0; i < sizeof(tg_iperf_candidates) / sizeof(tg_iperf_candidates[0]); i++) {
        if (!tg_probe_iperf(tg_iperf_candidates[i], ver, sizeof(ver)))
            continue;
        indigo_logger(LOG_LEVEL_DEBUG, "TG: %s is iperf %s",
                      tg_iperf_candidates[i], ver);
        if (strncmp(ver, TG_REQUIRED_IPERF_PREFIX,
                    strlen(TG_REQUIRED_IPERF_PREFIX)) == 0) {
            snprintf(tg_iperf_path, sizeof(tg_iperf_path), "%s", tg_iperf_candidates[i]);
            snprintf(tg_iperf_ver, sizeof(tg_iperf_ver), "%s", ver);
            tg_iperf_resolved = 1;
            indigo_logger(LOG_LEVEL_INFO, "TG using iperf %s at %s",
                          tg_iperf_ver, tg_iperf_path);
            return tg_iperf_path;
        }
    }
    indigo_logger(LOG_LEVEL_ERROR,
                  "TG: no iperf " TG_REQUIRED_IPERF_PREFIX "x found; refusing to run");
    return NULL;
}

/* ------------------------------------------------------------------ */
/* TLV helpers                                                         */
/* ------------------------------------------------------------------ */

/* Copy a TLV value into out as a NUL-terminated string. Returns 1 when present. */
static int tg_tlv_str(struct packet_wrapper *req, int id, char *out, size_t outlen)
{
    struct tlv_hdr *tlv = find_wrapper_tlv_by_id(req, id);

    if (!tlv || tlv->len == 0 || (size_t)tlv->len >= outlen)
        return 0;
    memset(out, 0, outlen);
    memcpy(out, tlv->value, tlv->len);
    return 1;
}

/* A boolean TLV carries the string "1" or "0". */
static int tg_tlv_flag(struct packet_wrapper *req, int id)
{
    char buf[8];

    if (!tg_tlv_str(req, id, buf, sizeof(buf)))
        return 0;
    return (strcmp(buf, "1") == 0);
}

/* ------------------------------------------------------------------ */
/* Instance table                                                      */
/* ------------------------------------------------------------------ */

static struct tg_instance *tg_find(const char *role, const char *srv_port)
{
    int i;

    for (i = 0; i < TG_MAX_INSTANCES; i++) {
        if (tg_table[i].in_use &&
            strcmp(tg_table[i].srv_port, srv_port) == 0 &&
            (role == NULL || strcmp(tg_table[i].role, role) == 0))
            return &tg_table[i];
    }
    return NULL;
}

static struct tg_instance *tg_alloc(void)
{
    int i;

    for (i = 0; i < TG_MAX_INSTANCES; i++)
        if (!tg_table[i].in_use)
            return &tg_table[i];
    return NULL;
}

static void tg_write_pidfile(struct tg_instance *inst)
{
    FILE *fp;

    snprintf(inst->pidfile, sizeof(inst->pidfile), "/tmp/tg_%s_pid_%s",
             (strcmp(inst->role, TG_ROLE_SERVER) == 0) ? "srv" : "cli", inst->srv_port);
    fp = fopen(inst->pidfile, "w");
    if (fp) {
        fprintf(fp, "%d\n", (int)inst->pid);
        fclose(fp);
    }
}

/* Recover a pid left behind by a previous run of the control app. */
static pid_t tg_read_pidfile(const char *role, const char *srv_port, char *path, size_t pathlen)
{
    FILE *fp;
    int pid = 0;

    snprintf(path, pathlen, "/tmp/tg_%s_pid_%s",
             (strcmp(role, TG_ROLE_SERVER) == 0) ? "srv" : "cli", srv_port);
    fp = fopen(path, "r");
    if (!fp)
        return 0;
    if (fscanf(fp, "%d", &pid) != 1)
        pid = 0;
    fclose(fp);
    return (pid_t)pid;
}

/* SIGTERM, then SIGKILL if it will not go. Kills the process group, because iperf
 * is started with setsid(). */
static void tg_kill_pid(pid_t pid)
{
    int i;

    if (pid <= 0)
        return;
    if (kill(-pid, SIGTERM) != 0 && errno == ESRCH)
        return;
    for (i = 0; i < 20; i++) {
        if (waitpid(pid, NULL, WNOHANG) == pid)
            return;
        if (kill(-pid, 0) != 0 && errno == ESRCH)
            return;
        usleep(50 * 1000);
    }
    kill(-pid, SIGKILL);
    waitpid(pid, NULL, WNOHANG);
}

/* Post a copy of a finished iperf log to the Tool's test-case log folder. The
 * /tmp copy is kept. Best effort: a failed upload never fails TG_STOP. */
static void tg_upload_log(const char *log)
{
    char path[S_BUFFER_LEN];

    if (!log || !log[0])
        return;
    if (!file_exists(log)) {
        indigo_logger(LOG_LEVEL_WARNING, "TG: log %s not found, not uploaded", log);
        return;
    }
    if (tool_addr == NULL) {
        indigo_logger(LOG_LEVEL_WARNING, "TG: no Tool address, %s not uploaded", log);
        return;
    }
    snprintf(path, sizeof(path), "%s", log);
    indigo_logger(LOG_LEVEL_INFO, "TG: uploading %s to the Tool", path);
    http_file_post(inet_ntoa(tool_addr->sin_addr), TOOL_POST_PORT,
                   ARTIFACTS_UPLOAD_API, path);
}

/* upload != 0 only from TG_STOP: the pre-clear in TG_START stops a previous run,
 * whose log belongs to that run, not to this test step. */
static void tg_release(struct tg_instance *inst, int upload)
{
    char log[S_BUFFER_LEN];

    if (!inst || !inst->in_use)
        return;
    tg_kill_pid(inst->pid);
    if (inst->pidfile[0])
        unlink(inst->pidfile);
    snprintf(log, sizeof(log), "%s", inst->log);
    memset(inst, 0, sizeof(*inst));
    if (upload)
        tg_upload_log(log);
}

/* Stop what is registered on this port.
 *
 * role == NULL stops both roles - that is what TG_STOP wants. Pass an explicit
 * role when pre-clearing before a start: a server and a client share the port
 * number by definition (the client connects TO it), so clearing both would kill
 * a peer running on this same host.
 *
 * An instance found only through its pidfile (control app restarted mid-test)
 * has no known log path, so it is stopped but not uploaded. */
static int tg_stop_port(const char *srv_port, const char *role, int upload)
{
    const char *both[] = { TG_ROLE_SERVER, TG_ROLE_CLIENT };
    const char *one[1];
    const char **roles = both;
    unsigned int nroles = 2;
    char path[S_BUFFER_LEN];
    struct tg_instance *inst;
    int stopped = 0;
    unsigned int r;

    if (role != NULL) { one[0] = role; roles = one; nroles = 1; }

    for (r = 0; r < nroles; r++) {
        inst = tg_find(roles[r], srv_port);
        if (inst) {
            tg_release(inst, upload);
            stopped++;
            continue;
        }
        /* Not in the table - the control app may have restarted mid-test. */
        {
            pid_t pid = tg_read_pidfile(roles[r], srv_port, path, sizeof(path));
            if (pid > 0) {
                tg_kill_pid(pid);
                unlink(path);
                stopped++;
            }
        }
    }
    return stopped;
}

static void tg_stop_all_upload(int upload)
{
    char cmd[S_BUFFER_LEN];
    int i;

    for (i = 0; i < TG_MAX_INSTANCES; i++)
        if (tg_table[i].in_use)
            tg_release(&tg_table[i], upload);

    /* Backstop for instances started before this table existed, or orphaned by a
     * crash. This is the ONLY place killall is still used. */
    memset(cmd, 0, sizeof(cmd));
    snprintf(cmd, sizeof(cmd), "killall %s 1>/dev/null 2>/dev/null", TG_EXEC_FILE_IPERF2);
    system(cmd);
}

/* Public entry point (tg_iperf.h): stop everything without uploading logs. */
void tg_stop_all(void)
{
    tg_stop_all_upload(0);
}

/* ------------------------------------------------------------------ */
/* Launching                                                         */
/* ------------------------------------------------------------------ */

/* fork + setsid + exec through a shell, so the redirection in cmd still applies but
 * we keep the pid. The old code used system("... &"), which discarded it and left
 * killall as the only way to stop anything. */
static pid_t tg_spawn(const char *cmd)
{
    pid_t pid = fork();

    if (pid < 0) {
        indigo_logger(LOG_LEVEL_ERROR, "TG: fork failed: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        setsid();
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    return pid;
}

static int tg_server_listening(const char *log)
{
    char line[BUFFER_LEN];
    FILE *fp = fopen(log, "r");
    int found = 0;

    if (!fp)
        return 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strstr(line, "Server listening on") != NULL) {
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found;
}

/* --histograms with no argument: iperf's defaults (0.1 ms bins, 100000 bins).
 * The per-run tuning TLVs were deprecated unused - see indigo_api.h. */
static void tg_histogram_arg(struct packet_wrapper *req, char *out, size_t outlen)
{
    memset(out, 0, outlen);
    if (tg_tlv_flag(req, TLV_TG_HISTOGRAMS))
        snprintf(out, outlen, "--histograms");
}

/* Log path for this run.
 *   TLV_TG_LOG_TAG given: /tmp/tg_<tag>_<srv|cli>_<port>.log (e.g. tg_s04_HE_UL_srv_5001.log)
 *   no tag:               /tmp/tg_<srv|cli>_log_<port>        (legacy name)
 * 
 * - The tag lands in a shell command line, so only [A-Za-z0-9_-]{1,32} is accepted. */
static int tg_log_path(struct packet_wrapper *req, int is_server, const char *srv_port,
                       char *log, size_t loglen, const char **err)
{
    struct tlv_hdr *tlv = find_wrapper_tlv_by_id(req, TLV_TG_LOG_TAG);
    const char *r = is_server ? "srv" : "cli";
    char tag[TG_LOG_TAG_MAX + 1];
    int i;

    if (!tlv) {
        snprintf(log, loglen, "/tmp/tg_%s_log_%s", r, srv_port);
        return 0;
    }
    if (tlv->len == 0 || tlv->len > TG_LOG_TAG_MAX) {
        *err = "TLV_TG_LOG_TAG must be 1-32 characters";
        return -1;
    }
    memset(tag, 0, sizeof(tag));
    memcpy(tag, tlv->value, tlv->len);
    for (i = 0; i < tlv->len; i++) {
        unsigned char c = (unsigned char)tag[i];
        if (!(isalnum(c) || c == '_' || c == '-')) {
            *err = "TLV_TG_LOG_TAG may contain only A-Z, a-z, 0-9, '_' and '-'";
            return -1;
        }
    }
    snprintf(log, loglen, "/tmp/tg_%s_%s_%s.log", tag, r, srv_port);
    return 0;
}

static int tg_build_server_cmd(struct packet_wrapper *req, char *cmd, size_t cmdlen,
                               char *log, size_t loglen, const char *srv_port,
                               const char **err)
{
    char srv_ip[64], trans_proto[8];
    char hist[128], enhanced[8], jitter_hist[32];
    const char *proto_tok = "";

    if (!tg_tlv_str(req, TLV_TG_SRV_IP, srv_ip, sizeof(srv_ip))) {
        *err = "TG_START(server) requires TLV_TG_SRV_IP";
        return -1;
    }
    if (tg_tlv_str(req, TLV_TRANS_PROTO, trans_proto, sizeof(trans_proto)) &&
        strcmp(trans_proto, "udp") == 0)
        proto_tok = "-u";

    snprintf(enhanced, sizeof(enhanced), "%s",
             tg_tlv_flag(req, TLV_TG_ENHANCED_OUTPUT) ? "-e" : "");
    tg_histogram_arg(req, hist, sizeof(hist));
    /* --jitter-histograms is UDP only; iperf rejects it for TCP. */
    memset(jitter_hist, 0, sizeof(jitter_hist));
    if (proto_tok[0] && tg_tlv_flag(req, TLV_TG_JITTER_HISTOGRAMS))
        snprintf(jitter_hist, sizeof(jitter_hist), "--jitter-histograms");

    if (tg_log_path(req, 1, srv_port, log, loglen, err) != 0)
        return -1;
    /* No -i: per-interval lines are not needed. The parser takes the cumulative
     * summary (t0 == 0.00, largest end), which iperf still prints. */
    snprintf(cmd, cmdlen, "%s -s %s -B %s -p %s %s %s %s > %s 2>&1",
             tg_resolve_iperf(), proto_tok, srv_ip, srv_port,
             enhanced, hist, jitter_hist, log);
    return 0;
}

static int tg_build_client_cmd(struct packet_wrapper *req, char *cmd, size_t cmdlen,
                               char *log, size_t loglen, const char *srv_port,
                               const char **err)
{
    char srv_ip[64], cli_ip[64], cli_port[16], trans_proto[8];
    char duration[16], framerate[32], tos[16];
    char bind[96], rate[48], tos_tok[32];
    char hist[128], enhanced[8], trip[32];
    const char *proto_tok = "";

    if (!tg_tlv_str(req, TLV_TG_SRV_IP, srv_ip, sizeof(srv_ip))) {
        *err = "TG_START(client) requires TLV_TG_SRV_IP";
        return -1;
    }
    /* Continuous transmission is not supported: with no stop-by-duration a client
     * could outlive the test. The script layer rejects it too. */
    if (!tg_tlv_str(req, TLV_TG_DURATION, duration, sizeof(duration)) ||
        atoi(duration) <= 0) {
        *err = "TG_START(client) requires a non-zero TLV_TG_DURATION";
        return -1;
    }
    if (tg_tlv_str(req, TLV_TRANS_PROTO, trans_proto, sizeof(trans_proto)) &&
        strcmp(trans_proto, "udp") == 0)
        proto_tok = "-u";

    memset(bind, 0, sizeof(bind));
    if (tg_tlv_str(req, TLV_TG_CLI_IP, cli_ip, sizeof(cli_ip)) &&
        tg_tlv_str(req, TLV_TG_CLI_PORT, cli_port, sizeof(cli_port)))
        snprintf(bind, sizeof(bind), "-B %s:%s", cli_ip, cli_port);

    memset(rate, 0, sizeof(rate));
    if (tg_tlv_str(req, TLV_TG_FRAMERATE, framerate, sizeof(framerate)))
        snprintf(rate, sizeof(rate), "-b %s", framerate);

    memset(tos_tok, 0, sizeof(tos_tok));
    if (tg_tlv_str(req, TLV_TOS, tos, sizeof(tos)))
        snprintf(tos_tok, sizeof(tos_tok), "-S %s", tos);

    snprintf(enhanced, sizeof(enhanced), "%s",
             tg_tlv_flag(req, TLV_TG_ENHANCED_OUTPUT) ? "-e" : "");
    snprintf(trip, sizeof(trip), "%s",
             tg_tlv_flag(req, TLV_TG_TRIP_TIMES) ? "--trip-times" : "");
    tg_histogram_arg(req, hist, sizeof(hist));

    if (tg_log_path(req, 0, srv_port, log, loglen, err) != 0)
        return -1;
    /* No -i: see the server builder. */
    snprintf(cmd, cmdlen, "%s -c %s -p %s %s %s %s %s -t %s %s %s %s > %s 2>&1",
             tg_resolve_iperf(), srv_ip, srv_port, proto_tok, bind, rate, tos_tok,
             duration, enhanced, trip, hist, log);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Handlers                                                            */
/* ------------------------------------------------------------------ */

int tg_start_impl(struct packet_wrapper *req, struct packet_wrapper *resp)
{
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_TG_SRV_NOT_OK;
    const char *err = NULL;
    char tg_type[16], role[16], srv_port[16];
    char cmd[L_BUFFER_LEN], log[S_BUFFER_LEN];
    struct tg_instance *inst;
    pid_t pid;
    int is_server;

    if (!tg_tlv_str(req, TLV_TG_TYPE, tg_type, sizeof(tg_type)) ||
        strcmp(tg_type, "Iperf_v2.2.1") != 0) {
        indigo_logger(LOG_LEVEL_ERROR, "TG: unsupported TG type");
        goto done;
    }
    if (tg_resolve_iperf() == NULL) {
        message = TLV_VALUE_TG_IPERF_NOT_OK;
        indigo_logger(LOG_LEVEL_ERROR, "TG: required iperf version unavailable");
        goto done;
    }
    if (!tg_tlv_str(req, TLV_TG_ROLE, role, sizeof(role)) ||
        (strcmp(role, TG_ROLE_SERVER) != 0 && strcmp(role, TG_ROLE_CLIENT) != 0)) {
        message = TLV_VALUE_TG_ROLE_NOT_OK;
        indigo_logger(LOG_LEVEL_ERROR, "TG: missing or invalid TLV_TG_ROLE");
        goto done;
    }
    if (!tg_tlv_str(req, TLV_TG_SRV_PORT, srv_port, sizeof(srv_port))) {
        indigo_logger(LOG_LEVEL_ERROR, "TG: missing TLV_TG_SRV_PORT");
        goto done;
    }

    is_server = (strcmp(role, TG_ROLE_SERVER) == 0);
    message = is_server ? TLV_VALUE_TG_SRV_NOT_OK : TLV_VALUE_TG_CLI_NOT_OK;

    memset(cmd, 0, sizeof(cmd));
    memset(log, 0, sizeof(log));
    if ((is_server
         ? tg_build_server_cmd(req, cmd, sizeof(cmd), log, sizeof(log), srv_port, &err)
         : tg_build_client_cmd(req, cmd, sizeof(cmd), log, sizeof(log), srv_port, &err)) != 0
        || err) {
        indigo_logger(LOG_LEVEL_ERROR, "TG: %s", err ? err : "could not build the iperf command");
        goto done;
    }

    /* Clear only a previous instance of the SAME role - see tg_stop_port().
     * No upload: that log belongs to the previous run. */
    tg_stop_port(srv_port, role, 0);

    inst = tg_alloc();
    if (!inst) {
        indigo_logger(LOG_LEVEL_ERROR, "TG: instance table is full");
        goto done;
    }

    indigo_logger(LOG_LEVEL_DEBUG, "TG start (%s): %s", role, cmd);
    pid = tg_spawn(cmd);
    if (pid <= 0)
        goto done;

    inst->in_use = 1;
    inst->pid = pid;
    snprintf(inst->role, sizeof(inst->role), "%s", role);
    snprintf(inst->srv_port, sizeof(inst->srv_port), "%s", srv_port);
    snprintf(inst->log, sizeof(inst->log), "%s", log);
    tg_write_pidfile(inst);

    if (is_server) {
        sleep(1);
        if (!tg_server_listening(inst->log)) {
            indigo_logger(LOG_LEVEL_ERROR,
                          "TG: server did not start listening on port %s", srv_port);
            tg_release(inst, 0);
            goto done;
        }
    } else {
        /* A client that dies immediately (bad bind, bad address) must not look healthy. */
        usleep(500 * 1000);
        if (waitpid(pid, NULL, WNOHANG) == pid) {
            indigo_logger(LOG_LEVEL_ERROR,
                          "TG: client exited immediately on port %s", srv_port);
            memset(inst, 0, sizeof(*inst));
            goto done;
        }
    }

    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    return 0;
}

int tg_stop_impl(struct packet_wrapper *req, struct packet_wrapper *resp)
{
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_TG_STOP_NOT_OK;
    char tg_type[16], srv_port[16];

    if (!tg_tlv_str(req, TLV_TG_TYPE, tg_type, sizeof(tg_type)) ||
        strcmp(tg_type, "Iperf_v2.2.1") != 0) {
        indigo_logger(LOG_LEVEL_ERROR, "TG: unsupported TG type");
        goto done;
    }

    /* Stopping here also uploads each stopped instance's log to the Tool. */
    if (tg_tlv_str(req, TLV_TG_SRV_PORT, srv_port, sizeof(srv_port))) {
        int stopped = tg_stop_port(srv_port, NULL, 1);
        indigo_logger(LOG_LEVEL_DEBUG, "TG stop: %d instance(s) on port %s",
                      stopped, srv_port);
    } else {
        tg_stop_all_upload(1);
        indigo_logger(LOG_LEVEL_DEBUG, "TG stop: all instances");
    }

    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;

done:
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    return 0;
}

/* iperf bit rates are decimal; byte counts are binary. Keeping these apart
 * is the point - the old convert_bw_unit() used 1024 for both. */
static double tg_bw_to_mbps(double v, const char *unit)
{
    switch (unit[0]) {
    case 'K': return v / 1000.0;
    case 'M': return v;
    case 'G': return v * 1000.0;
    case 'T': return v * 1000000.0;
    default:  return v / 1000000.0;     /* bare bits/sec */
    }
}

static double tg_time_to_ms(double v, const char *unit)
{
    if (strncmp(unit, "us", 2) == 0) return v / 1000.0;
    if (strncmp(unit, "ms", 2) == 0) return v;
    return v * 1000.0;                  /* s / sec */
}


/* 95th percentile from a T (latency) or J (jitter) histogram, in ms.
 *
 * Real 2.2.1 output:
 *   T8(f)-PDF: bin(w=100us):cnt(13376)=1:13376 (5.00/95.00/99.7%=1/1/1,Outliers=0,obl/obu=0/0) (0.026 ms/1792054574.804739)
 *
 * Notes that the real output forces:
 *  - the T line has a TRAILING "(max/timestamp)" group after the CI tuple, so the
 *    last '(' is the wrong anchor; anchor on "%=" instead;
 *  - the digit in "T8" is a sequence id and varies, so match on the kind char only;
 *  - bin width comes from bin(w=...) on the data line, not from the banner, which
 *    states it in a different unit;
 *  - bins are 1-based and value = bin * width is the bin's UPPER edge (D5);
 *  - the percentile is selected by LABEL, not by position - the triple is
 *    configurable via --histograms (D6).
 *
 * Works directly on the buffer rather than copying the line: a bins=100000
 * histogram line is far longer than BUFFER_LEN, and a truncated copy would yield
 * plausible-looking wrong numbers.
 * Returns 1 and sets *out_ms on success. */
static int tg_hist_p95_ms(const char *block, char kind, double *out_ms)
{
    const char *p = block;
    const char *best = NULL;
    double best_end = -1.0;
    int best_is_final = 0;

    while ((p = strstr(p, "-PDF:")) != NULL) {
        const char *k = p;
        const char *bol;
        int is_final = 0;
        double t0, t1;
        int id;

        /* back over an optional "(f)" then the digits to the kind character */
        if (k - block >= 3 && k[-1] == ')' && k[-2] == 'f' && k[-3] == '(') {
            is_final = 1;
            k -= 3;
        }
        while (k > block && isdigit((unsigned char)k[-1]))
            k--;
        if (k == block || k[-1] != kind) { p += 5; continue; }

        bol = k - 1;
        while (bol > block && bol[-1] != '\n') bol--;

        if (sscanf(bol, "[%d] %lf-%lf sec", &id, &t0, &t1) == 3) {
            if (is_final) { best = bol; best_is_final = 1; break; }
            if (t0 == 0.0 && t1 > best_end) { best_end = t1; best = bol; }
        }
        p += 5;
    }
    if (!best)
        return 0;
    (void)best_is_final;

    {
        const char *eol = strchr(best, '\n');
        const char *limit = eol ? eol : best + strlen(best);
        const char *w = strstr(best, "bin(w=");
        const char *pc = strstr(best, "%=");
        double binw = 0.0, p1, p2, p3;
        char bu[8] = "";
        int b1, b2, b3;
        const char *open_paren;

        if (!w || w >= limit || !pc || pc >= limit)
            return 0;
        if (sscanf(w + 6, "%lf%7[a-z]", &binw, bu) != 2)
            return 0;

        /* back up from "%=" to the '(' that opens the CI tuple */
        open_paren = pc;
        while (open_paren > best && *open_paren != '(')
            open_paren--;
        if (*open_paren != '(')
            return 0;
        if (sscanf(open_paren + 1, "%lf/%lf/%lf%%=%d/%d/%d",
                   &p1, &p2, &p3, &b1, &b2, &b3) != 6)
            return 0;

        {
            double width_ms = tg_time_to_ms(binw, bu);
            if (p1 > 94.5 && p1 < 95.5)      { *out_ms = b1 * width_ms; return 1; }
            else if (p2 > 94.5 && p2 < 95.5) { *out_ms = b2 * width_ms; return 1; }
            else if (p3 > 94.5 && p3 < 95.5) { *out_ms = b3 * width_ms; return 1; }
        }
    }
    return 0;
}

static void tg_add_double(struct packet_wrapper *resp, int tlv_id, double v)
{
    char buf[32];
    /* 3 dp, matching the Python side byte-for-byte. */
    snprintf(buf, sizeof(buf), "%.3f", v);
    fill_wrapper_tlv_bytes(resp, tlv_id, strlen(buf), buf);
}

static void tg_add_long(struct packet_wrapper *resp, int tlv_id, long v)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "%ld", v);
    fill_wrapper_tlv_bytes(resp, tlv_id, strlen(buf), buf);
}

/* Read a whole file into a malloc'd buffer. getline-style growth, because a
 * --histograms line with many bins can be far longer than BUFFER_LEN and a
 * truncated read would yield plausible-looking wrong numbers. */
static char *tg_read_file(const char *path)
{
    FILE *fp = fopen(path, "r");
    char *buf = NULL;
    size_t cap = 0, len = 0;
    size_t n;

    if (!fp)
        return NULL;
    cap = 8192;
    buf = malloc(cap);
    if (!buf) { fclose(fp); return NULL; }
    while ((n = fread(buf + len, 1, cap - len - 1, fp)) > 0) {
        len += n;
        if (len + 1 >= cap) {
            char *nb = realloc(buf, cap * 2);
            if (!nb) { free(buf); fclose(fp); return NULL; }
            buf = nb; cap *= 2;
        }
    }
    buf[len] = '\0';
    fclose(fp);
    return buf;
}

/* Start of the last session block; a server log is append-only across sessions. */
static char *tg_last_session(char *buf)
{
    char *p = buf, *last = buf, *q;

    while ((q = strstr(p, "connected with")) != NULL) {
        char *bol = q;
        while (bol > buf && bol[-1] != '\n') bol--;
        last = bol;
        p = q + 14;
    }
    return last;
}

/* Pick the cumulative summary: interval starts at 0.00, largest end. */
static char *tg_pick_summary(char *block, int want_rx)
{
    char *p = block, *best = NULL;
    double best_end = -1.0;

    while (p && *p) {
        char *eol = strchr(p, '\n');
        double t0, t1;
        int id;
        size_t n = eol ? (size_t)(eol - p) : strlen(p);
        char line[BUFFER_LEN];

        if (n < sizeof(line)) {
            memcpy(line, p, n); line[n] = '\0';
            if (!strstr(line, "-PDF:") && strstr(line, "Bytes") &&
                strstr(line, "bits/sec") &&
                sscanf(line, "[%d] %lf-%lf sec", &id, &t0, &t1) == 3 &&
                t0 == 0.0 && t1 > best_end) {
                /* A receive-style line has a jitter field in "<n> ms" form before
                 * Lost/Total; a transmit-style line goes straight to Write/Err/Timeo. */
                double xfer, bw, jit;
                char xu[8], bu[8], ju[8];
                int is_rx = (sscanf(strstr(line, " sec ") + 4,
                                    " %lf %7[KMGT]Bytes %lf %7[KMGT]bits/sec %lf %7s",
                                    &xfer, xu, &bw, bu, &jit, ju) == 6) &&
                            (ju[0] == 'm' || ju[0] == 'u' || ju[0] == 's');
                if (is_rx == want_rx) { best_end = t1; best = p; }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return best;
}

/* Receive-style summary -> the reduced TLV set. One set only: the caller has
 * already chosen which half of the log holds the receiver's view. */
static int tg_emit_rx(struct packet_wrapper *resp, char *line)
{
    double xfer, bw, jit, lavg, lmin, lmax, lstd;
    char xu[8] = "", bu[8] = "", ju[8] = "", lu[8] = "";
    long lost = 0, total = 0;
    char *p = strstr(line, " sec ");
    int got;

    if (!p)
        return 0;
    p += 4;
    got = sscanf(p, " %lf %7[KMGT]Bytes %lf %7[KMGT]bits/sec %lf %7s %ld/%ld",
                 &xfer, xu, &bw, bu, &jit, ju, &lost, &total);
    if (got < 8)
        return 0;

    tg_add_double(resp, TLV_TG_THROUGHPUT_MBPS, tg_bw_to_mbps(bw, bu));
    /* Recomputed from the exact counters. iperf prints its own percentage with
     * only 2 significant figures ("(76%)" for 76.261, "(0.71%)" for 0.7145),
     * so it is unusable as a measurement once loss exceeds ~10%. */
    tg_add_double(resp, TLV_TG_LOSS_PCT,
                  total ? (100.0 * (double)lost / (double)total) : 0.0);

    {
        char *q = strstr(p, "%)");
        if (q && sscanf(q + 2, " %lf/%lf/%lf/%lf %7s",
                        &lavg, &lmin, &lmax, &lstd, lu) == 5) {
            tg_add_double(resp, TLV_TG_LATENCY_MAX_MS, tg_time_to_ms(lmax, lu));
        }
    }
    return 1;
}

static void tg_line_copy(char *src, char *out, size_t outlen)
{
    char *eol = strchr(src, '\n');
    size_t n = eol ? (size_t)(eol - src) : strlen(src);

    if (n >= outlen) n = outlen - 1;
    memcpy(out, src, n);
    out[n] = '\0';
}

int tg_get_stats_impl(struct packet_wrapper *req, struct packet_wrapper *resp)
{
    int status = TLV_VALUE_STATUS_NOT_OK;
    char *message = TLV_VALUE_TG_STATS_NOT_OK;
    char tg_type[16], srv_port[16];
    struct tg_instance *inst = NULL;
    char *buf = NULL, *block, *peer, *line;
    char linebuf[BUFFER_LEN];
    int emitted = 0;

    if (!tg_tlv_str(req, TLV_TG_TYPE, tg_type, sizeof(tg_type)) ||
        strcmp(tg_type, "Iperf_v2.2.1") != 0) {
        indigo_logger(LOG_LEVEL_ERROR, "TG stats: unsupported TG type");
        goto done;
    }
    if (!tg_tlv_str(req, TLV_TG_SRV_PORT, srv_port, sizeof(srv_port))) {
        indigo_logger(LOG_LEVEL_ERROR, "TG stats: missing TLV_TG_SRV_PORT");
        goto done;
    }

    inst = tg_find(NULL, srv_port);
    if (!inst) {
        indigo_logger(LOG_LEVEL_ERROR, "TG stats: no run recorded for port %s", srv_port);
        goto done;
    }

    buf = tg_read_file(inst->log);
    if (!buf) {
        indigo_logger(LOG_LEVEL_ERROR, "TG stats: cannot read %s", inst->log);
        goto done;
    }

    block = tg_last_session(buf);
    peer = strstr(block, "Server Report:");

    if (strcmp(inst->role, TG_ROLE_SERVER) == 0) {
        /* This process received, so its own summary IS the measurement, and only
         * the receiving process prints the T/J histograms - P95 exists here. */
        double p95;
        if (tg_hist_p95_ms(block, 'T', &p95))
            tg_add_double(resp, TLV_TG_OWD_P95_MS, p95);
        if (tg_hist_p95_ms(block, 'J', &p95))
            tg_add_double(resp, TLV_TG_JITTER_P95_MS, p95);
        line = tg_pick_summary(block, 1);
        if (line) {
            tg_line_copy(line, linebuf, sizeof(linebuf));
            emitted = tg_emit_rx(resp, linebuf);
        }
    } else {
        /* This process sent, so its own line reports only what was offered. The
         * delivered figures are in the relayed "Server Report:" block. No
         * histograms are relayed, so P95 is unavailable for this role. */
        if (peer) {
            line = tg_pick_summary(peer, 1);
            if (line) {
                tg_line_copy(line, linebuf, sizeof(linebuf));
                emitted = tg_emit_rx(resp, linebuf);
            }
        }
    }

    if (!emitted) {
        indigo_logger(LOG_LEVEL_ERROR,
                      "TG stats: no summary line in %s yet", inst->log);
        goto done;
    }

    status = TLV_VALUE_STATUS_OK;
    message = TLV_VALUE_OK;

done:
    if (buf) free(buf);
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(message), message);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Time sync (chrony)                                                  */
/* ------------------------------------------------------------------ */

/* iperf --trip-times one-way delay = receiver clock - sender clock, so it is only
 * meaningful when both iperf ends agree on the time. The Endpoint runs chronyd as
 * the NTP server on its test-LAN address; the testbed STA runs chronyd as a client
 * and syncs to it over Wi-Fi after association. chronyd itself is started by
 * systemd (chrony.service); this code only checks it and drives it with chronyc.
 * This is the CLIENT side only.
 */
#define TG_TS_ROLE_CLIENT       "client"
#define TG_TS_WAIT_S            20          /* tracking checks, 1 s apart      */
#define TG_TS_FIELDS            14          /* chronyc -c tracking (v3.x/4.x)  */
#define TG_TS_REFID_LOCAL       "7F7F0101"

static const char *tg_chronyc_paths[] = {
    "/usr/bin/chronyc", "/usr/sbin/chronyc", "/bin/chronyc", "/sbin/chronyc", NULL
};

/* Server ip added by the last TG_TIME_SYNC, so the platform reset can undo it.
 * Empty when there is nothing to undo. */
static char tg_ts_server_ip[64] = "";

static const char *tg_ts_find_chronyc(void)
{
    int i;

    for (i = 0; tg_chronyc_paths[i]; i++)
        if (access(tg_chronyc_paths[i], X_OK) == 0)
            return tg_chronyc_paths[i];
    return NULL;
}

/* chronyc's write commands and systemctl start need root. */
static const char *tg_ts_sudo(void)
{
    return geteuid() == 0 ? "" : "sudo -n ";
}

/* Run a shell command, keep the last non-empty line of its output. Returns the
 * exit code. */
static int tg_ts_run(const char *cmd, char *out, size_t outlen)
{
    char line[BUFFER_LEN];
    FILE *fp;
    int rc;

    if (out && outlen)
        out[0] = '\0';
    fp = popen(cmd, "r");
    if (!fp) {
        indigo_logger(LOG_LEVEL_ERROR, "TG time sync: cannot run '%s'", cmd);
        return -1;
    }
    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (out && outlen && line[0] != '\0')
            snprintf(out, outlen, "%s", line);
    }
    rc = pclose(fp);
    rc = (rc != -1 && WIFEXITED(rc)) ? WEXITSTATUS(rc) : -1;
    indigo_logger(LOG_LEVEL_DEBUG, "TG time sync: '%s' -> %d '%s'", cmd, rc,
                  (out && outlen) ? out : "");
    return rc;
}

/* chronyd must be running under systemd; start it once if it is not. */
static int tg_ts_ensure_chronyd(const char *chronyc)
{
    char cmd[S_BUFFER_LEN];
    int i;

    if (tg_ts_run("systemctl is-active --quiet chrony", NULL, 0) != 0) {
        indigo_logger(LOG_LEVEL_INFO, "TG time sync: chrony.service not active, starting it");
        snprintf(cmd, sizeof(cmd), "%ssystemctl start chrony 2>&1", tg_ts_sudo());
        tg_ts_run(cmd, NULL, 0);
    }
    /* Give a freshly started daemon a few seconds to open its command socket. */
    snprintf(cmd, sizeof(cmd), "%s -n tracking >/dev/null 2>&1", chronyc);
    for (i = 0; i < 5; i++) {
        if (tg_ts_run(cmd, NULL, 0) == 0)
            return 1;
        sleep(1);
    }
    indigo_logger(LOG_LEVEL_ERROR, "TG time sync: chronyd is not answering");
    return 0;
}

/* Split a CSV line in place, keeping empty fields. Returns the field count. */
static int tg_ts_csv_split(char *line, char **fields, int max)
{
    int n = 0;
    char *p = line;

    while (n < max) {
        fields[n++] = p;
        p = strchr(p, ',');
        if (!p)
            break;
        *p++ = '\0';
    }
    return n;
}

static int tg_ts_tracking(const char *chronyc, char *source, size_t srclen, int *has_source,
                          double *correction_s, double *skew_ppm)
{
    char cmd[S_BUFFER_LEN], line[BUFFER_LEN];
    char *f[TG_TS_FIELDS + 2];

    snprintf(cmd, sizeof(cmd), "%s -c -n tracking 2>/dev/null", chronyc);
    if (tg_ts_run(cmd, line, sizeof(line)) != 0)
        return 0;
    if (tg_ts_csv_split(line, f, TG_TS_FIELDS + 2) < TG_TS_FIELDS)
        return 0;
    /* 0 Ref ID, 1 source, 2 stratum, 3 ref time, 4 system time, 5 last offset,
     * 6 RMS offset, 7 frequency, 8 residual freq, 9 skew, 10 root delay,
     * 11 root dispersion, 12 update interval, 13 leap status */
    snprintf(source, srclen, "%s", f[1]);
    *correction_s = atof(f[4]);
    *skew_ppm = atof(f[9]);
    *has_source = strcmp(f[13], "Normal") == 0 &&
                  strcmp(f[0], TG_TS_REFID_LOCAL) != 0 &&
                  strcmp(f[0], "00000000") != 0;
    return 1;
}

static int tg_ts_valid_ip(const char *ip)
{
    struct in_addr a4;
    struct in6_addr a6;

    return inet_pton(AF_INET, ip, &a4) == 1 || inet_pton(AF_INET6, ip, &a6) == 1;
}

static int tg_ts_client(const char *chronyc, const char *ip, struct packet_wrapper *resp,
                        char *reason, size_t rlen)
{
    char cmd[S_BUFFER_LEN], out[BUFFER_LEN], source[64] = "";
    double correction_s = 0, skew_ppm = 0;
    int i, rc, has_source = 0, have_tracking = 0, ok = 0;

    if (!tg_ts_ensure_chronyd(chronyc)) {
        snprintf(reason, rlen, "chrony.service is not running and could not be started");
        return 0;
    }

    /* Take EVERY configured source offline first, so the server ip is the only
     * source chronyd can select during the burst. */
    snprintf(cmd, sizeof(cmd), "%s%s offline 2>&1", tg_ts_sudo(), chronyc);
    tg_ts_run(cmd, out, sizeof(out));
    snprintf(tg_ts_server_ip, sizeof(tg_ts_server_ip), "%s", ip);

    /* Add the NTP server ip as the source and poll every 1-4 s while online */
    snprintf(cmd, sizeof(cmd), "%s%s add server %s iburst minpoll 0 maxpoll 2 maxdelay 0.02 2>&1",
             tg_ts_sudo(), chronyc, ip);
    rc = tg_ts_run(cmd, out, sizeof(out));
    if (rc != 0 && !strstr(out, "already")) {
        snprintf(reason, rlen, "chronyc add server %s failed: %s", ip, out);
        return 0;
    }
    /* Turn polling on */
    snprintf(cmd, sizeof(cmd), "%s%s online %s 2>&1", tg_ts_sudo(), chronyc, ip);
    tg_ts_run(cmd, out, sizeof(out));
    /* Take several sample quickly */
    snprintf(cmd, sizeof(cmd), "%s%s burst 4/8 %s 2>&1", tg_ts_sudo(), chronyc, ip);
    tg_ts_run(cmd, out, sizeof(out));

    /* Wait up to 15 s until chronyd tracks the server ip. No correction or skew
     * limit: they are logged for information only. */
    for (i = 0; i < TG_TS_WAIT_S; i++) {
        if (i > 0)
            sleep(1);
        if (!tg_ts_tracking(chronyc, source, sizeof(source), &has_source,
                            &correction_s, &skew_ppm))
            continue;
        have_tracking = 1;
        if (has_source && strcmp(source, ip) == 0) {
            ok = 1;
            break;
        }
    }

    /* Stop polling the server ip. The other sources are already offline and
     * stay offline until tg_time_sync_restore() at the platform reset. */
    snprintf(cmd, sizeof(cmd), "%s%s offline %s 2>&1", tg_ts_sudo(), chronyc, ip);
    tg_ts_run(cmd, out, sizeof(out));

    if (!have_tracking)
        snprintf(reason, rlen, "no usable output from chronyc tracking");
    else if (!ok)
        snprintf(reason, rlen, "clock not synced to %s within %d s (tracking '%s')",
                 ip, TG_TS_WAIT_S, source);
    else
        snprintf(reason, rlen, "%s", TLV_VALUE_OK);
    indigo_logger(ok ? LOG_LEVEL_INFO : LOG_LEVEL_ERROR,
                  "TG time sync: source '%s', correction %.9f s, skew %.3f ppm - %s",
                  source, correction_s, skew_ppm, reason);
    return ok;
}

int tg_time_sync_impl(struct packet_wrapper *req, struct packet_wrapper *resp)
{
    int status = TLV_VALUE_STATUS_NOT_OK;
    char reason[S_BUFFER_LEN];
    char role[16], ip[64];
    const char *chronyc = NULL;
    int ok = 0;

    snprintf(reason, sizeof(reason), "%s", TLV_VALUE_TG_TIME_SYNC_NOT_OK);

    if (!tg_tlv_str(req, TLV_TG_TIME_SYNC_ROLE, role, sizeof(role)) ||
        strcmp(role, TG_TS_ROLE_CLIENT) != 0) {
        snprintf(reason, sizeof(reason), "TG_TIME_SYNC: this platform is the NTP client only "
                 "(TG_TIME_SYNC_ROLE must be client)");
        goto done;
    }
    if (!tg_tlv_str(req, TLV_TG_TIME_SYNC_SERVER_IP, ip, sizeof(ip)) || !tg_ts_valid_ip(ip)) {
        snprintf(reason, sizeof(reason), "TG_TIME_SYNC requires a valid TG_TIME_SYNC_SERVER_IP");
        goto done;
    }
    chronyc = tg_ts_find_chronyc();
    if (!chronyc) {
        snprintf(reason, sizeof(reason), "chronyc not found - install chrony on this platform");
        goto done;
    }

    ok = tg_ts_client(chronyc, ip, resp, reason, sizeof(reason));
    if (ok)
        status = TLV_VALUE_STATUS_OK;

done:
    if (!ok)
        indigo_logger(LOG_LEVEL_ERROR, "TG time sync: %s", reason);
    fill_wrapper_message_hdr(resp, API_CMD_RESPONSE, req->hdr.seq);
    fill_wrapper_tlv_byte(resp, TLV_STATUS, status);
    fill_wrapper_tlv_bytes(resp, TLV_MESSAGE, strlen(reason), reason);
    return 0;
}

/* Undo tg_ts_client() at the platform reset.
 * Deletes the test NTP server and brings the configured sources back online. */
void tg_time_sync_restore(void)
{
    char cmd[S_BUFFER_LEN];
    const char *chronyc;

    if (tg_ts_server_ip[0] == '\0')
        return;
    chronyc = tg_ts_find_chronyc();
    if (chronyc) {
        /* Delete first so the "online" below does not revive the Endpoint,
         * which is unreachable once the STA disassociates. */
        snprintf(cmd, sizeof(cmd), "%s%s delete %s 2>&1", tg_ts_sudo(), chronyc,
                 tg_ts_server_ip);
        tg_ts_run(cmd, NULL, 0);
        snprintf(cmd, sizeof(cmd), "%s%s online 2>&1", tg_ts_sudo(), chronyc);
        tg_ts_run(cmd, NULL, 0);
        indigo_logger(LOG_LEVEL_INFO, "TG time sync: removed %s, other sources back online",
                      tg_ts_server_ip);
    }
    tg_ts_server_ip[0] = '\0';
}
