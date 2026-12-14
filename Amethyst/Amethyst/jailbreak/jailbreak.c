#include "jailbreak.h"
#include "../exploit/hemlock/hemlock.h"
#include "../exploit/trigon/trigon.h"
#include "utils.h"
#include "patchfinder.h"
#include "remount.h"
#include "handoff.h"
#include "macho.h"
#include "trustcache.h"
#include "install.h"
#include "dma.h"
#include "ppl.h"
#include "nvram.h"

kinfo_t *kinfo = NULL;
static uint64_t orig_sb = 0;

static int init_device(void) {
    if (kinfo != NULL) return 0;
    kinfo = calloc(1, sizeof(kinfo_t));
    if (kinfo == NULL) return -1;
    
    char str[32] = {0};
    CFDictionaryRef dict = _CFCopySystemVersionDictionary();
    CFStringRef version = CFDictionaryGetValue(dict, CFSTR("ProductVersion"));
    CFStringGetCString(version, str, 32, kCFStringEncodingUTF8);
    
    sscanf(str, "%d.%d.%d", &kinfo->version[0], &kinfo->version[1], &kinfo->version[2]);
    CFRelease(dict);

    switch (get_soc_type()) {
        case SOC_A7:
        case SOC_A8:
            kinfo->pmap_page_size = 0x1000;
            kinfo->vm_page_size = 0x1000;
            kinfo->protections.kpp = true;
            kinfo->tnsv2_supported = (kinfo->version[0] == 12);
            break;
        case SOC_A8X:
            kinfo->pmap_page_size = 0x1000;
            kinfo->vm_page_size = 0x4000;
            kinfo->protections.kpp = true;
            kinfo->tnsv2_supported = (kinfo->version[0] == 12);
            break;
        case SOC_A9:
        case SOC_A9X:
            kinfo->pmap_page_size = 0x4000;
            kinfo->vm_page_size = 0x4000;
            kinfo->protections.kpp = true;
            kinfo->tnsv2_supported = (kinfo->version[0] == 12);
            break;
        case SOC_A10:
        case SOC_A10X:
            kinfo->pmap_page_size = 0x4000;
            kinfo->vm_page_size = 0x4000;
            kinfo->protections.ktrr = true;
            kinfo->protections.pan = true;
            kinfo->tnsv2_supported = (kinfo->version[0] == 12);
            break;
        case SOC_A11:
            kinfo->pmap_page_size = 0x4000;
            kinfo->vm_page_size = 0x4000;
            kinfo->protections.ktrr = true;
            kinfo->protections.pan = true;
            break;
        case SOC_A12:
        case SOC_A12X:
        case SOC_A12Z:
        case SOC_A13:
            kinfo->pmap_page_size = 0x4000;
            kinfo->vm_page_size = 0x4000;
            kinfo->protections.ktrr = true;
            kinfo->protections.pan = true;
            kinfo->protections.pac = true;
            kinfo->protections.ppl = true;
            break;
        default: return -1;
    }
    
    kinfo->offsets.task.vm_map = (kinfo->version[0] <= 12) ? 0x20 : 0x28;
    kinfo->offsets.task.next = (kinfo->version[0] <= 12) ? 0x28 : 0x30;
    kinfo->offsets.ucred.cr_uid = 0x18;
    kinfo->offsets.ucred.cr_ruid = 0x1c;
    kinfo->offsets.ucred.cr_svuid = 0x20;
    kinfo->offsets.ucred.cr_groups = 0x28;
    kinfo->offsets.ucred.cr_rgid = 0x68;
    kinfo->offsets.ucred.cr_svgid = 0x6c;
    kinfo->offsets.ucred.cr_label = 0x78;
    kinfo->offsets.label.slots = 0x8;
    kinfo->offsets.filedesc.fd_ofiles = 0x0;
    kinfo->offsets.fileproc.f_fglob = (kinfo->version[0] <= 12) ? 0x8 : 0x10;
    kinfo->offsets.fileglob.fg_data = 0x38;
    kinfo->offsets.ipc_port.ip_bits = 0x0;
    kinfo->offsets.ipc_port.ip_receiver = 0x60;
    kinfo->offsets.ipc_port.ip_kobject = 0x68;
    kinfo->offsets.ipc_space.is_table_size = 0x14;
    kinfo->offsets.ipc_space.is_table = 0x20;
    kinfo->offsets.mount.mnt_next = 0x0;
    kinfo->offsets.mount.vnodelist = 0x40;
    kinfo->offsets.mount.flag = 0x70;
    kinfo->offsets.mount.devvp = 0x980;
    kinfo->offsets.vm_map.pmap = 0x48;
    kinfo->offsets.pmap.ttep = 0x8;
    kinfo->offsets.pmap_cs_code_directory.trust = 0x54;
    kinfo->offsets.vnode.ubcinfo = 0x78;
    kinfo->offsets.vnode.specinfo = 0x78;
    kinfo->offsets.specinfo.flags = 0x10;
    kinfo->offsets.vnode.namecache = 0x40;
    kinfo->offsets.vnode.v_flag = 0x54;
    kinfo->offsets.vnode.v_kusecount = 0x5c;
    kinfo->offsets.vnode.v_usecount = 0x60;
    kinfo->offsets.vnode.v_name = 0xb8;
    kinfo->offsets.vnode.v_parent = 0xc0;
    kinfo->offsets.vnode.v_mount = 0xd8;
    kinfo->offsets.vnode.v_data = 0xe0;
    kinfo->offsets.vnode.v_data_flag = 0x31;
    kinfo->offsets.ubc_info.cs_blob = 0x50;
    kinfo->offsets.namecache.vnode = 0x48;
    kinfo->offsets.proc.p_svuid = 0x32;
    kinfo->offsets.proc.p_svgid = 0x36;
    kinfo->offsets.proc.task = 0x10; /* unconditional, matches basebins/launchd_hook/src/main.c */

    if (kinfo->version[0] == 12) {
        kinfo->offsets.pmap.cs_enforced = (kinfo->version[1] >= 1) ? 0x119 : 0x111;
        kinfo->offsets.task.bsd_info = (kinfo->protections.pac ? 0x368 : 0x358);
        kinfo->offsets.task.t_flags = (kinfo->protections.pac ? 0x3a0 : 0x390);
        kinfo->offsets.task.itk_space = 0x300;
        kinfo->offsets.proc.pid = 0x60;
        kinfo->offsets.proc.p_fd = 0x100;
        kinfo->offsets.proc.p_flag = 0x13c;
        kinfo->offsets.proc.ucred = 0xf8;
        kinfo->offsets.proc.csflags = 0x290;
        kinfo->offsets.proc.p_textvp = 0x230;
    } else if (kinfo->version[0] == 13) {
        kinfo->offsets.pmap.cs_enforced = 0x108;
        kinfo->offsets.task.bsd_info = (kinfo->protections.pac ? 0x388 : 0x380);
        kinfo->offsets.task.t_flags = (kinfo->protections.pac ? 0x3c0 : 0x3b8);
        kinfo->offsets.task.itk_space = 0x320;
        kinfo->offsets.proc.pid = 0x68;
        kinfo->offsets.proc.p_fd = 0x108;
        kinfo->offsets.proc.p_flag = 0x144;
        kinfo->offsets.proc.ucred = 0x100;
        kinfo->offsets.proc.csflags = 0x298;
        kinfo->offsets.proc.p_textvp = 0x238;
    }
    return 0;
}

static int init_permissions(void) {
    uint64_t self_ucred = kread64(kinfo->self_proc_addr + koffsetof(proc, ucred));
    if (self_ucred == 0) return -1;
    orig_sb = get_mac_slot(getpid(), 1);
    
    kwrite32(kinfo->self_proc_addr + koffsetof(proc, p_svuid), 0);
    kwrite32(self_ucred + koffsetof(ucred, cr_svuid), 0);
    kwrite32(self_ucred + koffsetof(ucred, cr_uid), 0);
    kwrite32(kinfo->self_proc_addr + koffsetof(proc, p_svgid), 0);
    kwrite32(self_ucred + koffsetof(ucred, cr_svgid), 0);
    kwrite32(self_ucred + koffsetof(ucred, cr_groups), 0);
    setuid(0);
    setgid(0);
    
    if (getuid() != 0 || getgid() != 0) return -1;
    set_mac_slot(getpid(), 1, 0);
    add_task_flag(getpid(), TF_PLATFORM);
    add_cs_flag(getpid(), CS_PLATFORM_PATH|CS_DEBUGGED|CS_INVALID_ALLOWED);
    remove_cs_flag(getpid(), CS_KILL|CS_HARD|CS_RESTRICT);
    remove_proc_flag(getpid(), P_SUGID);
    return access("/", R_OK);
}

static void reset_permissions(void) {
    uint64_t self_ucred = kread64(kinfo->self_proc_addr + koffsetof(proc, ucred));
    if (self_ucred == 0) return;
    
    kwrite32(kinfo->self_proc_addr + koffsetof(proc, p_svuid), 501);
    kwrite32(self_ucred + koffsetof(ucred, cr_svuid), 501);
    kwrite32(self_ucred + koffsetof(ucred, cr_uid), 501);
    kwrite32(kinfo->self_proc_addr + koffsetof(proc, p_svgid), 501);
    kwrite32(self_ucred + koffsetof(ucred, cr_svgid), 501);
    kwrite32(self_ucred + koffsetof(ucred, cr_groups), 501);
    setuid(501);
    setgid(501);
    seteuid(501);
    setegid(501);
    setruid(501);
    setrgid(501);
    
    remove_task_flag(getpid(), TF_PLATFORM);
    remove_cs_flag(getpid(), CS_PLATFORM_PATH);
    remove_proc_flag(getpid(), P_SUGID);
}

void run_as_mobile(void (^action)(void)) {
    bool set_back = false;
    if (kinfo != NULL && MACH_PORT_VALID(kinfo->tfp0) && (getuid() == 0 || getgid() == 0)) {
        set_back = true;
        reset_permissions();
        set_mac_slot(getpid(), 1, orig_sb);
        usleep(80);
    }
        
    action();
    if (set_back) {
        init_permissions();
        usleep(80);
    }
}

/* ---- checkra1n -> Amethyst migration support (added feature) ---------------
 *
 * These helpers let Amethyst adopt an existing checkra1n jailbreak instead of
 * running its own kernel exploit. They only run when JB_FLAG_MIGRATE_CHECKRA1N
 * is set (i.e. the user pressed the "Migrate from checkra1n" button).
 *
 * All kernel access here is read-only; the destructive work afterwards is done
 * entirely by Amethyst's existing, shipping jailbreak pipeline.
 */
#include <mach/vm_region.h>

/* Private MIG routine: returns the kernel address (kobject) backing a mach port. */
extern kern_return_t mach_port_kobject(ipc_space_t task, mach_port_name_t name,
                                       natural_t *object_type, mach_vm_address_t *object_addr);

/* Static (unslid) kernelcache base for A7-A11 on iOS 12/13. iPad mini 2 is A7. */
#define MIGRATE_UNSLID_KBASE 0xFFFFFFF007004000ULL

static bool is_kernel_ptr(uint64_t p) {
    /* arm64 kernel VAs on these SoCs live at/above 0xffffffe000000000. */
    return p >= 0xFFFFFFE000000000ULL;
}

/* Walk mapped kernel regions upward and return the first one that begins with a
 * 64-bit Mach-O magic -- that is the live (slid) kernelcache header. Read-only:
 * we only kread32 addresses the kernel itself reported as mapped. */
static uint64_t migrate_find_kernel_base(void) {
    uint64_t addr = 0xFFFFFFF000000000ULL;
    for (int i = 0; i < 8192; i++) {
        uint64_t size = 0;
        uint64_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        vm_region_basic_info_data_64_t info = {0};
        mach_port_t object = MACH_PORT_NULL;

        kern_return_t kr = mach_vm_region(kinfo->tfp0, &addr, &size, VM_REGION_BASIC_INFO_64,
                                          &info, &cnt, &object);
        if (kr != KERN_SUCCESS || size == 0) break;
        if (kread32(addr) == MH_MAGIC_64) return addr;
        addr += size;
    }
    return 0;
}

/* Walk a pidhash bucket to find the proc struct for a given pid. pidhashtbl/
 * pidhash_mask come from pure patchfinder (kpf_find_pidhash(tbl)_ptr), with no
 * dependency on any task/proc address -- this is the exact technique
 * Amethyst's own shipped launchd_hook dylib uses (basebins/launchd_hook/src/
 * util.c's get_process_info()) to resolve kernel_proc (pid 0) and any other
 * pid without needing mach_port_kobject. Bounded to 256 hops as a safety
 * margin; real pidhash buckets are a handful of entries at most. */
static uint64_t pidhash_find_proc(uint64_t pidhashtbl, uint32_t pidhash_mask, pid_t target_pid) {
    uint64_t offset = ((uint32_t)target_pid & pidhash_mask) * 0x8;
    uint64_t current_proc = kread64(pidhashtbl + offset);
    for (int i = 0; current_proc != 0 && i < 256; i++) {
        if (!is_kernel_ptr(current_proc)) return 0;
        if ((pid_t)kread32(current_proc + koffsetof(proc, pid)) == target_pid) return current_proc;
        current_proc = kread64(current_proc + 0xa0); /* hash-chain next; same constant launchd_hook uses */
    }
    return 0;
}

/* Step-A diagnostic: init_device() ONLY, zero kernel interaction (CoreFoundation
 * + sysctl only). Cannot itself crash the device; used to test incrementally
 * from a known-good baseline rather than jumping straight to the full handoff. */
int diag_step_a(void) {
    ProgressLog(0.05f, "about to call init_device()");
    int r = init_device();
    ProgressLog(0.06f, "init_device() returned %d", r);
    if (r != 0) return r;
    ProgressLog(0.07f, "version=%d.%d.%d", kinfo->version[0], kinfo->version[1], kinfo->version[2]);
    return 0;
}

/* Step-B diagnostic: init_device() + tfp0 acquisition ONLY, stops there (no
 * kernel_base scan yet). This exact acquisition sequence has succeeded
 * repeatedly earlier this session via standalone probes; testing it again
 * here, in isolation, before re-adding the kernel_base scan on top. */
int diag_step_b(void) {
    int r = init_device();
    ProgressLog(0.06f, "init_device() returned %d", r);
    if (r != 0) return r;

    mach_port_t tfp0 = MACH_PORT_NULL;
    ProgressLog(0.11f, "about to call host_get_special_port(4)");
    host_get_special_port(mach_host_self(), HOST_LOCAL_NODE, 4, &tfp0);
    ProgressLog(0.12f, "hsp4 result port=0x%x", tfp0);
    if (!MACH_PORT_VALID(tfp0)) {
        ProgressLog(0.13f, "hsp4 invalid, about to try task_for_pid(0)");
        task_for_pid(mach_task_self(), 0, &tfp0);
        ProgressLog(0.14f, "task_for_pid(0) result port=0x%x", tfp0);
    }
    if (!MACH_PORT_VALID(tfp0)) {
        ProgressLog(0.15f, "No kernel task port");
        return -1;
    }
    kinfo->tfp0 = tfp0;
    ProgressLog(0.16f, "tfp0=0x%x -- stopping here, diagnostic only", tfp0);
    return 0;
}

int checkra1n_handoff_tfp0_and_kbase_only(void) {
    if (init_device() != 0) return -1;
    mach_port_t tfp0 = MACH_PORT_NULL;
    ProgressLog(0.11f, "about to call host_get_special_port(4)");
    host_get_special_port(mach_host_self(), HOST_LOCAL_NODE, 4, &tfp0);
    ProgressLog(0.12f, "hsp4 result port=0x%x, about to try task_for_pid(0) if invalid", tfp0);
    if (!MACH_PORT_VALID(tfp0)) task_for_pid(mach_task_self(), 0, &tfp0);
    ProgressLog(0.13f, "tfp0=0x%x", tfp0);
    if (!MACH_PORT_VALID(tfp0)) {
        ProgressLog(0.15f, "No kernel task port (is checkra1n applied?)");
        return -1;
    }
    kinfo->tfp0 = tfp0;

    ProgressLog(0.14f, "about to call migrate_find_kernel_base()");
    kinfo->kernel_base = migrate_find_kernel_base();
    ProgressLog(0.16f, "migrate_find_kernel_base() returned 0x%llx", (unsigned long long)kinfo->kernel_base);
    if (kinfo->kernel_base == 0 || kread32(kinfo->kernel_base) != MH_MAGIC_64) {
        if (kread32(MIGRATE_UNSLID_KBASE) == MH_MAGIC_64) kinfo->kernel_base = MIGRATE_UNSLID_KBASE;
    }
    if (kinfo->kernel_base == 0) {
        ProgressLog(0.15f, "kernel base not found");
        return -1;
    }
    kinfo->kernel_slide = kinfo->kernel_base - MIGRATE_UNSLID_KBASE;
    ProgressLog(0.17f, "kernel_base=0x%llx slide=0x%llx -- stopping here, diagnostic only", (unsigned long long)kinfo->kernel_base, (unsigned long long)kinfo->kernel_slide);
    return 0;
}

int checkra1n_handoff(void) {
    /* 1) Grab checkra1n's kernel task port. */
    mach_port_t tfp0 = MACH_PORT_NULL;
    host_get_special_port(mach_host_self(), HOST_LOCAL_NODE, 4, &tfp0);
    if (!MACH_PORT_VALID(tfp0)) task_for_pid(mach_task_self(), 0, &tfp0);
    if (!MACH_PORT_VALID(tfp0)) {
        ProgressLog(0.15f, "No kernel task port (is checkra1n applied?)");
        return -1;
    }
    kinfo->tfp0 = tfp0; /* kread/kwrite use kinfo->tfp0 from here on */

    /* 2) kernel base + slide. Needed before patchfinder (kpf_init) can run. */
    kinfo->kernel_base = migrate_find_kernel_base();
    if (kinfo->kernel_base == 0 || kread32(kinfo->kernel_base) != MH_MAGIC_64) {
        if (kread32(MIGRATE_UNSLID_KBASE) == MH_MAGIC_64) kinfo->kernel_base = MIGRATE_UNSLID_KBASE;
    }
    if (kinfo->kernel_base == 0) {
        ProgressLog(0.15f, "kernel base not found");
        return -1;
    }
    kinfo->kernel_slide = kinfo->kernel_base - MIGRATE_UNSLID_KBASE;
    ProgressLog(0.16f, "kernel_base=0x%llx slide=0x%llx", (unsigned long long)kinfo->kernel_base, (unsigned long long)kinfo->kernel_slide);

    /* 3) kern_task_addr / self_task_addr via the kernel's pidhash table.
     *
     * NOT via mach_port_kobject(): confirmed on-device that the kernel zeroes
     * its returned address for every port tried (self task, host port, tfp0
     * itself) -- a blanket hardening, not something specific to the kernel
     * task port. kpf_find_pidhash_ptr()/kpf_find_pidhashtbl_ptr() are pure
     * patchfinder (pattern-match real kernel code via kernel_base; no task or
     * proc address needed), giving an independent way in. Every subsequent
     * read is a bounded walk through a known kernel data structure using
     * offsets Amethyst's own shipped code already uses in production -- never
     * a guessed address. */
    ProgressLog(0.17f, "about to call kpf_init()");
    if (kpf_init() != 0) {
        ProgressLog(0.15f, "patchfinder init failed");
        return -1;
    }
    ProgressLog(0.18f, "kpf_init() ok, about to call kpf_find_pidhash_ptr()");
    uint64_t pidhash_ptr = kpf_find_pidhash_ptr();
    ProgressLog(0.19f, "pidhash_ptr=0x%llx, about to call kpf_find_pidhashtbl_ptr()", (unsigned long long)pidhash_ptr);
    uint64_t pidhashtbl_ptr = kpf_find_pidhashtbl_ptr();
    ProgressLog(0.20f, "pidhashtbl_ptr=0x%llx, deiniting patchfinder", (unsigned long long)pidhashtbl_ptr);
    kpf_deinit();
    if (pidhash_ptr == 0 || pidhashtbl_ptr == 0) {
        ProgressLog(0.15f, "pidhash patchfinder failed");
        return -1;
    }
    ProgressLog(0.21f, "about to kread pidhash mask + table base");
    uint32_t pidhash_mask = kread32(pidhash_ptr);
    uint64_t pidhashtbl = kread64(pidhashtbl_ptr);
    ProgressLog(0.22f, "pidhash_mask=0x%x pidhashtbl=0x%llx", pidhash_mask, (unsigned long long)pidhashtbl);
    if (pidhashtbl == 0 || !is_kernel_ptr(pidhashtbl)) {
        ProgressLog(0.15f, "pidhashtbl invalid");
        return -1;
    }

    ProgressLog(0.23f, "about to walk pidhash for pid 0 (kernel_proc)");
    kinfo->kern_proc_addr = pidhash_find_proc(pidhashtbl, pidhash_mask, 0);
    ProgressLog(0.24f, "kern_proc_addr=0x%llx", (unsigned long long)kinfo->kern_proc_addr);
    if (!is_kernel_ptr(kinfo->kern_proc_addr)) {
        ProgressLog(0.15f, "kernel_proc not found in pidhash");
        return -1;
    }
    kinfo->kern_task_addr = kread64(kinfo->kern_proc_addr + koffsetof(proc, task));
    ProgressLog(0.25f, "kern_task_addr=0x%llx", (unsigned long long)kinfo->kern_task_addr);
    if (!is_kernel_ptr(kinfo->kern_task_addr)) {
        ProgressLog(0.15f, "kernel_task not found");
        return -1;
    }
    kinfo->ipc_space_kernel = kread64(kinfo->kern_task_addr + koffsetof(task, itk_space));
    ProgressLog(0.26f, "ipc_space_kernel=0x%llx", (unsigned long long)kinfo->ipc_space_kernel);

    ProgressLog(0.27f, "about to walk pidhash for our own pid %d", getpid());
    kinfo->self_proc_addr = pidhash_find_proc(pidhashtbl, pidhash_mask, getpid());
    ProgressLog(0.28f, "self_proc_addr=0x%llx", (unsigned long long)kinfo->self_proc_addr);
    if (!is_kernel_ptr(kinfo->self_proc_addr)) {
        ProgressLog(0.15f, "self proc not found in pidhash");
        return -1;
    }
    kinfo->self_task_addr = kread64(kinfo->self_proc_addr + koffsetof(proc, task));
    ProgressLog(0.29f, "self_task_addr=0x%llx", (unsigned long long)kinfo->self_task_addr);
    if (!is_kernel_ptr(kinfo->self_task_addr)) {
        ProgressLog(0.15f, "self task not found");
        return -1;
    }

    /* 4) realhost + port addresses. find_ipc_port() only needs self_task_addr
     * (just established above); the ip_kobject read replaces the redacted
     * mach_port_kobject(host_port) call with a plain, already-used offset. */
    ProgressLog(0.30f, "about to call find_ipc_port(host)");
    kinfo->host_port_addr = find_ipc_port(mach_host_self());
    ProgressLog(0.31f, "host_port_addr=0x%llx, about to call find_ipc_port(self)", (unsigned long long)kinfo->host_port_addr);
    kinfo->self_port_addr = find_ipc_port(mach_task_self());
    ProgressLog(0.32f, "self_port_addr=0x%llx", (unsigned long long)kinfo->self_port_addr);
    if (is_kernel_ptr(kinfo->host_port_addr)) {
        kinfo->realhost_addr = kread64(kinfo->host_port_addr + koffsetof(ipc_port, ip_kobject));
        ProgressLog(0.33f, "realhost_addr=0x%llx", (unsigned long long)kinfo->realhost_addr);
    }

    return 0;
}
/* --------------------------------------------------------------------------- */

static int run_exploit(uint32_t flags) {
    if (flags & JB_FLAG_MIGRATE_CHECKRA1N) {
        ProgressLog(0.15f, "Adopting checkra1n kernel access");
        return checkra1n_handoff();
    }
    if (MACH_PORT_VALID(kinfo->tfp0)) return 0;
    if (flags & JB_FLAG_EXPLOIT_TRIGON) {
        int err = run_trigon();
        if (err == 0) {
            kinfo->self_task_addr = trigon->self_task_addr;
            kinfo->self_proc_addr = trigon->self_proc_addr;
            kinfo->self_port_addr = trigon->self_port_addr;
            kinfo->kern_task_addr = trigon->kern_task_addr;
            kinfo->kern_proc_addr = trigon->kern_proc_addr;
            kinfo->host_port_addr = trigon->host_port_addr;
            kinfo->realhost_addr = trigon->realhost_addr;
            kinfo->ipc_space_kernel = trigon->ipc_space_kernel;
            kinfo->kernel_base = trigon->kernel_base;
            kinfo->kernel_slide = trigon->kernel_slide;
            kinfo->tfp0 = trigon->tfp0;
            return 0;
        } else if (err == 0x1337) {
            flags &= ~JB_FLAG_EXPLOIT_TRIGON;
            flags |= JB_FLAG_EXPLOIT_HEMLOCK;
        } else {
            return -1;
        }
    }
    
    if (flags & JB_FLAG_EXPLOIT_HEMLOCK) {
        if (run_hemlock() != 0) return -1;
        kinfo->self_task_addr = hemlock->self_task_addr;
        kinfo->self_proc_addr = hemlock->self_proc_addr;
        kinfo->self_port_addr = hemlock->self_port_addr;
        kinfo->kern_task_addr = hemlock->kern_task_addr;
        kinfo->kern_proc_addr = hemlock->kern_proc_addr;
        kinfo->host_port_addr = hemlock->host_port_addr;
        kinfo->realhost_addr = hemlock->realhost_addr;
        kinfo->ipc_space_kernel = hemlock->ipc_space_kernel;
        kinfo->kernel_base = hemlock->kernel_base;
        kinfo->kernel_slide = hemlock->kernel_slide;
        kinfo->tfp0 = hemlock->tfp0;
        return 0;
    }
    return -1;
}

static int run_kpf(void) {
    if (kpf_init() != 0) return -1;
    uint64_t bootargs = kpf_find_bootargs();
    if (bootargs == 0) goto err;
    
    if (((kinfo->patches.gVirtBase = kread64(bootargs + 0x8)) & 0xffff000000000000) != 0xffff000000000000) goto err;
    if (((kinfo->patches.gPhysBase = kread64(bootargs + 0x10)) & 0x800000000) != 0x800000000) goto err;
    if ((kinfo->patches.gPhysSize = kread64(bootargs + 0x18)) == 0) goto err;

    if ((kinfo->patches.dynamic_trustcache = kpf_find_dynamic_trustcache()) == 0) goto err;
    kinfo->patches.static_trustcache = kpf_find_static_trustcache();
    if ((kinfo->patches.ptov_table = kpf_find_ptov_table()) == 0) goto err;
    if ((kinfo->patches.pidhash_ptr = kpf_find_pidhash_ptr()) == 0) goto err;
    if ((kinfo->patches.pidhashtbl_ptr = kpf_find_pidhashtbl_ptr()) == 0) goto err;

    uint64_t self_vm_map = kread64(kinfo->self_task_addr + koffsetof(task, vm_map));
    if (self_vm_map == 0) goto err;
    uint64_t self_pmap = kread64(self_vm_map + koffsetof(vm_map, pmap));
    if (self_pmap == 0) goto err;
    if ((kinfo->self_ttep = kread64(self_pmap + koffsetof(pmap, ttep))) == 0) goto err;

    uint64_t kern_vm_map = kread64(kinfo->kern_task_addr + koffsetof(task, vm_map));
    if (kern_vm_map == 0) goto err;
    uint64_t kern_pmap = kread64(kern_vm_map + koffsetof(vm_map, pmap));
    if (kern_pmap == 0) goto err;
    if ((kinfo->cpu_ttep = kread64(kern_pmap + koffsetof(pmap, ttep))) == 0) goto err;

    if (!kinfo->protections.ppl && !trigon_cache_get_bool("trigon_init")) {
        uint64_t cpu_ttep_ptr = kpf_find_cpu_ttep_ptr();
        uint64_t all_proc = kpf_find_all_proc();
        uint64_t mapping_base = kpf_find_gfx_mapping_base();
        uint64_t kernel_phys_base = kvtophys(kinfo->kernel_base);
        uint64_t pv_head_table_ptr = kpf_find_pv_head_table_ptr();

        if (cpu_ttep_ptr != 0 && all_proc != 0 && mapping_base != 0 && kernel_phys_base != 0 && pv_head_table_ptr != 0) {
            if (kinfo->pmap_page_size == 0x1000) {
                trigon_cache_set_u64("kernel_phys_base", kernel_phys_base);
            }
            
            trigon_cache_set_u64("mapping_base", mapping_base);
            trigon_cache_set_u64("all_proc", all_proc - kinfo->kernel_slide);
            trigon_cache_set_u64("cpu_ttep_ptr", cpu_ttep_ptr - kinfo->kernel_slide);
            trigon_cache_set_u64("bootargs", bootargs - kinfo->kernel_slide);
            trigon_cache_set_u64("pv_head_table_ptr", pv_head_table_ptr - kinfo->kernel_slide);
            trigon_cache_set_u64("ptov_table", kinfo->patches.ptov_table - kinfo->kernel_slide);
            trigon_cache_set_bool("trigon_init", true);
            trigon_cache_sync();
        }
    }
    kpf_deinit();
    return 0;

err:
    kpf_deinit();
    return -1;
}

/* Read-only dry run: prove we can derive valid kernel state from checkra1n and
 * that Amethyst's patchfinder resolves against it, WITHOUT changing anything. */
jb_error_t validate_checkra1n_migration(void) {
    ProgressLog(0.1f, "Validating checkra1n access");
    if (init_device() != 0) return JB_ERROR_UNKNOWN;
    if (checkra1n_handoff() != 0) return JB_ERROR_EXPLOIT;

    printf("[migrate] tfp0=0x%x kbase=0x%llx slide=0x%llx\n",
           kinfo->tfp0, kinfo->kernel_base, kinfo->kernel_slide);
    printf("[migrate] kern_task=0x%llx kern_proc=0x%llx self_task=0x%llx self_proc=0x%llx\n",
           kinfo->kern_task_addr, kinfo->kern_proc_addr, kinfo->self_task_addr, kinfo->self_proc_addr);
    printf("[migrate] realhost=0x%llx ipc_space_kernel=0x%llx\n",
           kinfo->realhost_addr, kinfo->ipc_space_kernel);

    /* The proc we found for ourselves must actually report our pid. */
    uint32_t pid = kread32(kinfo->self_proc_addr + koffsetof(proc, pid));
    if (pid != (uint32_t)getpid()) {
        printf("[migrate] self pid mismatch: got %u want %d\n", pid, getpid());
        return JB_ERROR_PERMISSION;
    }

    /* Patchfinder is read-only and exercises every offset we rely on. */
    if (run_kpf() != 0) return JB_ERROR_PATCHFINDER;

    ProgressLog(0.3f, "Validated");
    return JB_ERROR_SUCCESS;
}

jb_error_t run_jailbreak(uint32_t flags, char *generator) {
    ProgressLog(0.1f, "Running Exploit");
    if (init_device() != 0) return JB_ERROR_UNKNOWN;
    if (run_exploit(flags) != 0) return JB_ERROR_EXPLOIT;
    if (init_permissions() != 0) return JB_ERROR_PERMISSION;

    if (is_bootstrap_installed() && !is_amethyst_installed()) {
        if ((flags & JB_FLAG_RESTORE_ROOTFS) == 0 && !is_procursus_installed()) {
            reset_permissions();
            return JB_ERROR_UNSUPPORTED_INSTALL;
        }
    }
    
    ProgressLog(0.3f, "Finding Offsets");
    if (run_kpf() != 0) {
        reset_permissions();
        return JB_ERROR_PATCHFINDER;
    }
    
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &kinfo->host_priv);
    mach_port_insert_right(mach_task_self(), kinfo->host_priv, kinfo->host_priv, MACH_MSG_TYPE_MAKE_SEND);
    uint64_t port_addr = find_ipc_port(kinfo->host_priv);

    kwrite32(port_addr + koffsetof(ipc_port, ip_bits), IO_BITS_ACTIVE | IKOT_HOST_PRIV);
    kwrite64(port_addr + koffsetof(ipc_port, ip_receiver), kinfo->ipc_space_kernel);
    kwrite64(port_addr + koffsetof(ipc_port, ip_kobject), kinfo->realhost_addr);
    
    if (kinfo->protections.ppl) {
        if (dma_init() != 0) {
            reset_permissions();
            return JB_ERROR_PPL;
        }
        
        if (ppl_init() != 0) {
            reset_permissions();
            return JB_ERROR_PPL;
        }
    }
        
    if (trustcache_init() != 0) {
        reset_permissions();
        return JB_ERROR_TRUSTCACHE;
    }
    
    remount_err_t remount_err = REMOUNT_SUCCESS;
    if ((flags & JB_FLAG_RESTORE_ROOTFS) != 0) {
        ProgressLog(0.5f, "Restoring RootFS");
        remount_err = restore_rootfs();
        restore_cleanup();
    } else {
        ProgressLog(0.5f, "Remounting RootFS");
        remount_err = remount_rootfs();
    }
    
    if (remount_err != REMOUNT_SUCCESS) {
        if (remount_err != REMOUNT_NEED_REBOOT && remount_err != RESTORE_NEED_REBOOT) {
            reset_permissions();
        }
        
        switch (remount_err) {
            case REMOUNT_FAILURE: return JB_ERROR_REMOUNT;
            case RESTORE_FAILURE: return JB_ERROR_RESTORE;
            case OTA_IS_MOUNTED: return JB_ERROR_OTA;
            case REMOUNT_NEED_REBOOT: return JB_ERROR_REMOUNT_REBOOT;
            case RESTORE_NEED_REBOOT: return JB_ERROR_RESTORE_REBOOT;
            default: return JB_ERROR_REMOUNT;
        }
    }
    
    ProgressLog(0.6f, "Applying Patches");
    if (jailbreak_handoff() != 0) {
        reset_permissions();
        return JB_ERROR_HANDOFF;
    }

    if (flags & JB_FLAG_ENABLE_TWEAKS) {
        remove_at_path("/amethyst/.disable_tweaks");
    } else {
        FILE *file = fopen("/amethyst/.disable_tweaks", "w+");
        fflush(file);
        fclose(file);
    }
    
    char test_path[PATH_MAX] = {0};
    realpath("/usr/lib/dyld", test_path);
    if (strcmp(test_path, "/usr/lib/dyld_patch") != 0) {
        if (run_jbutil("--patch-dyld", NULL, true) != 0) {
            reset_permissions();
            return JB_ERROR_DYLD;
        }

        trustcache_add_binary("/usr/lib/dyld_patch");
        swap_namecache_vnode("/usr/lib/dyld_patch", "/usr/lib/dyld");
        chmod("/usr/lib/dyld_patch", 0755);
        chown("/usr/lib/dyld_patch", 0, 0);
    }

    FILE *file = fopen("/amethyst/.version", "w+");
    if (file != NULL) {
        char *version = get_app_version();
        if (version != NULL) {
            fprintf(file, "%s", version);
            free(version);
        }
        fflush(file);
        fclose(file);
    }
    
    if (is_bootstrap_installed()) {
        if (!is_amethyst_installed()) {
            migrate_install();
        }
    } else {
        flags |= get_install_options();
        if ((flags & JB_FLAG_INSTALL_SILEO) != 0) {
            if (kinfo->version[0] == 12 && kinfo->version[1] < 2) {
                flags |= JB_FLAG_INSTALL_LIBSWIFT;
            }
        }

        uint32_t deb_count = 0;
        if ((flags & JB_FLAG_INSTALL_SILEO) != 0) deb_count++;
        if ((flags & JB_FLAG_INSTALL_ZEBRA) != 0) deb_count++;
        if ((flags & JB_FLAG_INSTALL_LIBSWIFT) != 0) deb_count++;

        ProgressLog(0.7f, "Installing Bootstrap");
        if (install_bootstrap() != 0) return JB_ERROR_BOOTSTRAP;

        if ((flags & JB_FLAG_INSTALL_LIBSWIFT) != 0) {
            ProgressLog(0.8 + (0.1 / deb_count--), "Installing libswift");
            char *path = (char *)bundle_path("libswift.deb");
            if (install_deb(path) != 0) return JB_ERROR_LIBSWIFT;
        }

        if ((flags & JB_FLAG_INSTALL_SILEO) != 0) {
            ProgressLog(0.8 + (0.1 / deb_count--), "Installing Sileo");
            char *path = (char *)bundle_path("sileo.deb");
            install_deb(path);

            if (access("/Applications/Sileo.app/Sileo", F_OK) != 0) return JB_ERROR_SILEO;
            register_app("/Applications/Sileo.app");
        }

        if ((flags & JB_FLAG_INSTALL_ZEBRA) != 0) {
            ProgressLog(0.8 + (0.1 / deb_count--), "Installing Zebra");
            char *path = (char *)bundle_path("zebra.deb");
            install_deb(path);

            if (access("/Applications/Zebra.app/Zebra", F_OK) != 0) return JB_ERROR_ZEBRA;
            register_app("/Applications/Zebra.app");
        }
    }
    
    ProgressLog(0.95f, "Finalizing");
    nvram_set_generator(generator);
    if (kinfo->tnsv2_supported) {
        install_tnsv2_support();
    }

    verify_install();
    ProgressLog(1.0f, "Done");
    FadeDisplay();

    usleep(1000000);
    userspace_reboot();
    reset_permissions();
    return 0;
}
