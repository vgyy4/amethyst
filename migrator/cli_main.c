/*
 * migrator-cli — runs Amethyst's OWN, tested jailbreak/*.c logic as a plain
 * command-line executable (no UIKit, no SpringBoard launch) over an SSH root
 * shell on an already checkra1n-jailbroken device.
 *
 * WHY THIS EXISTS: the Amethyst GUI app cannot borrow checkra1n's kernel task
 * port — checkra1n does not share it with UI-app-context processes (confirmed:
 * checkra1n/BugTracker#1739, "UI apps running as root are generally cursed").
 * A root CLI process CAN get it via task_for_pid(0) (confirmed empirically on
 * real hardware with a minimal probe). This tool is that CLI process, but
 * instead of hand-rolled/guessed kernel reads (which caused two kernel panics
 * in earlier minimal probes), it calls Amethyst's actual, shipping,
 * version-matched kernel code (utils.c's kread/kwrite/koffsetof tables,
 * remount.c, install.c, trustcache.c) completely unmodified.
 *
 * Two subcommands:
 *   validate  — calls validate_checkra1n_migration(). READ-ONLY. Obtains the
 *               kernel task port and resolves kernel offsets/patchfinder
 *               results, but writes nothing to kernel or disk. Safe to run
 *               repeatedly.
 *   migrate   — calls run_jailbreak() with JB_FLAG_MIGRATE_CHECKRA1N (reuse
 *               checkra1n's kernel access instead of running Amethyst's own
 *               exploit) and JB_FLAG_RESTORE_ROOTFS (required: this device's
 *               checkra1n bootstrap, if any, is bingner/Substrate, not
 *               Procursus, so it must be replaced rather than adopted).
 *               DESTRUCTIVE. Ends in a userspace reboot (SSH will drop — that
 *               is the expected, successful end state, not a crash).
 *
 * Resource files (bootstrap-1500.tar.lzfse, sileo.deb, tnsv2_updater*.deb) are
 * resolved via bundle_path(), which looks next to this executable's own path
 * (see jailbreak/utils.c) — so they must be copied alongside this binary.
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include "../Amethyst/Amethyst/jailbreak/jailbreak.h"
#include "../Amethyst/Amethyst/jailbreak/install.h"

/* --- stubs for the 4 symbols normally defined in ui/MainController.m (UIKit) ---
 * This CLI never has a UIKit UI, so these just log to stdout / no-op. */

void ProgressLog(float progress, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    printf("[%.0f%%] ", progress * 100.0f);
    vprintf(fmt, args);
    printf("\n");
    fflush(stdout);
    va_end(args);
}

char *get_app_version(void) {
    return NULL; /* no app bundle; install_tnsv2_support() handles NULL safely */
}

void FadeDisplay(void) {
    /* no-op: no display session over SSH */
}

uint32_t get_install_options(void) {
    return 0; /* caller (cli_main's main()) sets JB_FLAG_INSTALL_SILEO itself */
}

void ShowAlert(const char *title, const char *msg, const char *btn, void (^action)(void)) {
    printf("[ALERT] %s: %s\n", title ? title : "", msg ? msg : "");
    fflush(stdout);
    if (action) action();
}

/* --- stubs for trigon's NSUserDefaults-backed offset cache (defined for real
 * in ui/AppDelegate.m, which we don't compile here). Our flags never select
 * JB_FLAG_EXPLOIT_TRIGON, so these are never functionally exercised -- except
 * that run_kpf() (called unconditionally, by every exploit path including
 * ours) checks trigon_cache_get_bool("trigon_init") as a perf memoization
 * before doing some EXTRA, trigon-specific offset scans. Returning true here
 * skips that extra, unnecessary work for our checkra1n-migrate path, keeping
 * kernel reads to the minimum run_kpf() already needs regardless of exploit. */
bool trigon_cache_get_bool(char *key) { (void)key; return true; }
uint64_t trigon_cache_get_u64(char *key) { (void)key; return 0; }
int trigon_cache_set_bool(char *key, bool value) { (void)key; (void)value; return 0; }
int trigon_cache_set_u64(char *key, uint64_t value) { (void)key; (void)value; return 0; }
void trigon_cache_sync(void) {}

static const char *err_name(jb_error_t e) {
    switch (e) {
        case JB_ERROR_SUCCESS: return "SUCCESS";
        case JB_ERROR_EXPLOIT: return "EXPLOIT (could not borrow checkra1n's kernel task port)";
        case JB_ERROR_PERMISSION: return "PERMISSION";
        case JB_ERROR_PATCHFINDER: return "PATCHFINDER";
        case JB_ERROR_TRUSTCACHE: return "TRUSTCACHE";
        case JB_ERROR_PPL: return "PPL";
        case JB_ERROR_REMOUNT: return "REMOUNT";
        case JB_ERROR_RESTORE: return "RESTORE";
        case JB_ERROR_OTA: return "OTA (update file mounted, delete it and retry)";
        case JB_ERROR_REMOUNT_REBOOT: return "REMOUNT_REBOOT (reboot needed, this is progress not failure)";
        case JB_ERROR_RESTORE_REBOOT: return "RESTORE_REBOOT (reboot needed, this is progress not failure)";
        case JB_ERROR_HANDOFF: return "HANDOFF";
        case JB_ERROR_DYLD: return "DYLD";
        case JB_ERROR_BOOTSTRAP: return "BOOTSTRAP";
        case JB_ERROR_SILEO: return "SILEO";
        case JB_ERROR_ZEBRA: return "ZEBRA";
        case JB_ERROR_LIBSWIFT: return "LIBSWIFT";
        case JB_ERROR_UNSUPPORTED_INSTALL: return "UNSUPPORTED_INSTALL";
        default: return "UNKNOWN";
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s [validate|migrate]\n", argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "validate") == 0) {
        printf("=== migrator-cli: validate (READ-ONLY, writes nothing) ===\n");
        jb_error_t err = validate_checkra1n_migration();
        printf("\nRESULT: %s (%d)\n", err_name(err), err);
        if (kinfo != NULL) {
            printf("kernel_base=0x%llx\n", (unsigned long long)kinfo->kernel_base);
        }
        return (err == JB_ERROR_SUCCESS) ? 0 : 1;
    }

    if (strcmp(argv[1], "migrate") == 0) {
        printf("=== migrator-cli: MIGRATE (DESTRUCTIVE) ===\n");
        uint32_t flags = JB_FLAG_MIGRATE_CHECKRA1N | JB_FLAG_INSTALL_SILEO;
        /* Only force a RootFS restore (wipe) when there's an existing foreign
         * (non-Procursus) bootstrap to replace -- e.g. checkra1n's own
         * bingner/Cydia bootstrap. A device with NO bootstrap at all (this is
         * is_bootstrap_installed()==false) has nothing to wipe: forcing a
         * restore there would be unnecessary and more invasive than needed
         * (restore_rootfs() unregisters every existing app, does a heavier
         * snapshot-revert dance) -- the plain remount_rootfs() path is correct
         * and is what run_jailbreak() takes when this flag is absent. */
        if (is_bootstrap_installed() && !is_procursus_installed()) {
            printf("foreign (non-Procursus) bootstrap detected -> forcing RootFS restore\n");
            flags |= JB_FLAG_RESTORE_ROOTFS;
        } else if (!is_bootstrap_installed()) {
            printf("no existing bootstrap -> plain remount, no restore needed\n");
        } else {
            printf("existing Procursus bootstrap detected -> will adopt, no restore needed\n");
        }
        fflush(stdout);
        jb_error_t err = run_jailbreak(flags, "amethyst-migrator");
        printf("\nRESULT: %s (%d)\n", err_name(err), err);
        return (err == JB_ERROR_SUCCESS || err == JB_ERROR_RESTORE_REBOOT || err == JB_ERROR_REMOUNT_REBOOT) ? 0 : 1;
    }

    fprintf(stderr, "unknown subcommand '%s'\n", argv[1]);
    return 1;
}
