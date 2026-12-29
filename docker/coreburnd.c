/*
 * coreburnd -- Fenwick Systems legacy field-logging daemon,
 * legendary tier. NX + canary + PIE + full RELRO this time. Full
 * RELRO locks the GOT down hard -- so this tier's write primitive
 * deliberately never aims at it. There's a perfectly good
 * programmer-defined function pointer (`g_dispatch`) sitting in
 * ordinary writable .data instead, and RELRO was never going to
 * protect that.
 *
 * ALLOC/WRITE/FREE/LEAK manage up to 4 heap "note" slots. The bug:
 * WRITE never checks whether a slot has already been FREEd. Free a
 * slot (its chunk goes into glibc's tcache, which overlays its own
 * `next`/`key` bookkeeping directly on top of the chunk's former
 * user data), then WRITE into that same slot anyway: the payload
 * lands exactly on tcache's own linked-list metadata. Forge a
 * (safe-linking-encoded) `next` pointer aimed at `g_dispatch`'s own
 * address, and the SECOND same-size ALLOC after the poisoned one
 * pops a chunk living at `&g_dispatch` itself -- malloc() handing
 * back memory the attacker chose, not memory a genuine allocation
 * would ever occupy. A WRITE into that "chunk" is a write to
 * `g_dispatch` directly.
 *
 * `LEAK <idx>` discloses a slot's own heap address (needed to
 * compute safe-linking's XOR mask) and `STAT` discloses
 * `g_dispatch`'s current (PIE-relative) value -- both are honest,
 * deliberately-provided service features, same as every earlier
 * tier's leak command.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7607
#define MAX_NOTES 4
#define NOTE_MIN 24
#define NOTE_MAX 120

static const char *DEBUG_BUILD_TAG = "DBG_BUILD=HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "coreburn-legendary-tcachepoison";
static char FLAG_PREFIX[16] = "HLC";

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "%s{%.10s}", FLAG_PREFIX, hex);
}

static void send_line(int fd, const char *s) { write(fd, s, strlen(s)); }

static ssize_t read_until(int fd, char *out, size_t cap, char stop) {
    size_t i = 0;
    while (i + 1 < cap) {
        ssize_t n = read(fd, out + i, 1);
        if (n <= 0) return -1;
        i++;
        if (out[i - 1] == stop) break;
    }
    out[i] = '\0';
    return (ssize_t)i;
}

static int readn(int fd, char *out, size_t want) {
    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, out + got, want - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static void default_dispatch(int fd) {
    send_line(fd, "no special action configured.\n");
}

/* Set once, early in handle_client, before any heap poisoning starts --
 * win_shell must never call hlc_flag()/HMAC() itself, since by the time
 * it runs the tcache is already deliberately corrupted. */
static char g_flag4[64];

static void win_shell(int fd) {
    char msg[256];
    int ml = snprintf(msg, sizeof(msg),
        "WIN: g_dispatch hijacked via tcache poisoning. Flag 4: %s\n"
        "Spawning a shell on this connection...\n", g_flag4);
    write(fd, msg, ml);
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "/bin/sh -i <&%d >&%d 2>&%d", fd, fd, fd);
    system(cmd);
    close(fd);
    _exit(0);
}

/* Full RELRO protects the GOT, not ordinary .data -- this is the
 * actual target of the whole exercise. 16-byte aligned so a forged
 * tcache chunk landing here passes glibc's own alignment sanity
 * check on the popped pointer. */
static void (*g_dispatch)(int) __attribute__((aligned(16))) = default_dispatch;

/* Never called directly -- forged into g_dispatch instead. Referenced
 * here (unreachable) only so the linker keeps it at a discoverable
 * symbol/address. */
static void (*keep_win_shell_symbol)(int) __attribute__((used)) = win_shell;

static void handle_client(int fd) {
    char *notes[MAX_NOTES] = {0};
    unsigned int note_sizes[MAX_NOTES] = {0};
    int note_freed[MAX_NOTES] = {0};
    int checkpoint_awarded = 0;

    /* Precompute every flag this connection could ever need, up front,
     * before any ALLOC/FREE/WRITE happens. hlc_flag() calls OpenSSL's
     * HMAC(), which mallocs its own scratch state internally -- if that
     * happened AFTER the heap has been deliberately poisoned, it would
     * itself pop the now-corrupted tcache entry and abort the service. */
    char f1[64], f3[64];
    hlc_flag(1, f1, sizeof(f1));
    hlc_flag(3, f3, sizeof(f3));
    hlc_flag(4, g_flag4, sizeof(g_flag4));

    char banner[896];
    snprintf(banner, sizeof(banner),
        "=== FENWICK SYSTEMS coreburnd (legendary/tcachepoison build) ===\n"
        "Recon flag: %s\n"
        "NX + canary + PIE + full RELRO on this build. Challenge binary:\n"
        "GET /coreburnd on the file port.\n"
        "Commands: HELP, ALLOC <idx> <size>, WRITE <idx> <len>\\n<data>,\n"
        "FREE <idx>, LEAK <idx>, STAT, DISPATCH\n",
        f1);
    send_line(fd, banner);

    char line[128];
    for (;;) {
        ssize_t n = read_until(fd, line, sizeof(line), '\n');
        if (n <= 0) break;
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = '\0';

        if (strncmp(line, "HELP", 4) == 0) {
            send_line(fd, "ALLOC <idx 0..3> <size 24..120> -- allocate a note.\n"
                          "WRITE <idx> <len>\\n<data> -- write up to that note's own size.\n"
                          "FREE <idx> -- release it. LEAK <idx> -- show its address.\n"
                          "STAT -- show g_dispatch's current value. DISPATCH -- call it.\n");
        } else if (strncmp(line, "ALLOC ", 6) == 0) {
            unsigned int idx = 0, size = 0;
            if (sscanf(line + 6, "%u %u", &idx, &size) != 2 ||
                idx >= MAX_NOTES || size < NOTE_MIN || size > NOTE_MAX) {
                send_line(fd, "ERR usage: ALLOC <idx 0..3> <size 24..120>\n");
                continue;
            }
            if (notes[idx] != NULL && !note_freed[idx]) {
                send_line(fd, "ERR slot in use\n");
                continue;
            }
            notes[idx] = malloc(size);
            note_sizes[idx] = size;
            note_freed[idx] = 0;
            send_line(fd, "ok\n");

            if (!checkpoint_awarded && notes[idx] == (char *)&g_dispatch) {
                checkpoint_awarded = 1;
                char msg[128];
                snprintf(msg, sizeof(msg),
                    "CHECKPOINT: allocation landed on g_dispatch itself. Flag 3: %s\n", f3);
                send_line(fd, msg);
            }
        } else if (strncmp(line, "WRITE ", 6) == 0) {
            unsigned int idx = 0, len = 0;
            if (sscanf(line + 6, "%u %u", &idx, &len) != 2 || idx >= MAX_NOTES) {
                send_line(fd, "ERR usage: WRITE <idx> <len>\\n<data>\n");
                continue;
            }
            if (notes[idx] == NULL || len == 0 || len > note_sizes[idx]) {
                send_line(fd, "ERR bad write\n");
                continue;
            }
            char buf[NOTE_MAX];
            if (readn(fd, buf, len) < 0) break;
            /* VULN: no check against note_freed[idx] -- a freed slot's
             * memory is still writable through its own tracked pointer. */
            memcpy(notes[idx], buf, len);
            send_line(fd, "ok\n");
        } else if (strncmp(line, "FREE ", 5) == 0) {
            unsigned int idx = 0;
            if (sscanf(line + 5, "%u", &idx) != 1 || idx >= MAX_NOTES) {
                send_line(fd, "ERR usage: FREE <idx>\n");
                continue;
            }
            if (notes[idx] == NULL || note_freed[idx]) {
                send_line(fd, "ERR nothing to free\n");
                continue;
            }
            free(notes[idx]);
            note_freed[idx] = 1;
            send_line(fd, "ok\n");
        } else if (strncmp(line, "LEAK ", 5) == 0) {
            unsigned int idx = 0;
            if (sscanf(line + 5, "%u", &idx) != 1 || idx >= MAX_NOTES || notes[idx] == NULL) {
                send_line(fd, "ERR usage: LEAK <idx>\n");
                continue;
            }
            char msg[64];
            snprintf(msg, sizeof(msg), "slot %u address: %p\n", idx, (void *)notes[idx]);
            send_line(fd, msg);
        } else if (strncmp(line, "STAT", 4) == 0) {
            char msg[64];
            snprintf(msg, sizeof(msg), "dispatch=%p\n", (void *)g_dispatch);
            send_line(fd, msg);
        } else if (strncmp(line, "DISPATCH", 8) == 0) {
            g_dispatch(fd); /* VULN: called through unconditionally */
        } else {
            send_line(fd, "ERR unknown command\n");
        }
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    const char *prefix = getenv("FLAG_PREFIX");
    if (prefix) snprintf(FLAG_PREFIX, sizeof(FLAG_PREFIX), "%s", prefix);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "coreburnd listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
