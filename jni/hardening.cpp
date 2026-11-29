#include <jni.h>
#include <link.h>
#include <elf.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <pthread.h>
#include <stdarg.h>

static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_jni_hooked = false;

// Simpan MethodID sensitif yang dicari oleh .so target lewat JNI
static jmethodID g_mid_isMultiWindow = nullptr;
static jmethodID g_mid_isPiP = nullptr;
static jmethodID g_mid_hasWindowFocus = nullptr;
static jmethodID g_mid_getInt = nullptr;
static jmethodID g_mid_getString = nullptr;
static jmethodID g_mid_getLockTaskState = nullptr;
static jmethodID g_mid_isInLockTask = nullptr;
static jmethodID g_mid_hasTransport = nullptr;
static jmethodID g_mid_isDebugger = nullptr;

static bool is_sensitive_path(const char *path) {
    if (!path) return false;
    return strstr(path, "/su") != nullptr ||
           strstr(path, "magisk") != nullptr ||
           strstr(path, "supersu") != nullptr ||
           strstr(path, "daemonsu") != nullptr ||
           strstr(path, "frida") != nullptr ||
           strstr(path, "xposed") != nullptr ||
           strstr(path, "lsposed") != nullptr ||
           strstr(path, "substrate") != nullptr ||
           strstr(path, "riru") != nullptr ||
           strstr(path, "zygisk") != nullptr;
}

// ============================================================
// 1. HOOK LIBC (PROPERTIES, FILESYSTEM, /PROC, PTRACE)
// ============================================================

static int hooked_system_property_get(const char *name, char *value) {
    if (name && value) {
        if (strcmp(name, "init.svc.adbd") == 0) {
            strcpy(value, "stopped");
            return 7;
        }
        if (strcmp(name, "ro.debuggable") == 0 ||
            strcmp(name, "ro.kernel.qemu") == 0 ||
            strcmp(name, "ro.boot.qemu") == 0) {
            strcpy(value, "0");
            return 1;
        }
        if (strcmp(name, "ro.secure") == 0) {
            strcpy(value, "1");
            return 1;
        }
        if (strcmp(name, "ro.build.tags") == 0) {
            strcpy(value, "release-keys");
            return 12;
        }
        if (strcmp(name, "ro.build.type") == 0) {
            strcpy(value, "user");
            return 4;
        }
    }
    typedef int (*orig_t)(const char *, char *);
    static orig_t orig = (orig_t)dlsym(RTLD_NEXT, "__system_property_get");
    return orig ? orig(name, value) : 0;
}

static int hooked_openat(int dirfd, const char *pathname, int flags, mode_t mode) {
    if (is_sensitive_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    typedef int (*orig_t)(int, const char *, int, mode_t);
    static orig_t orig = (orig_t)dlsym(RTLD_NEXT, "openat");
    return orig ? orig(dirfd, pathname, flags, mode) : -1;
}

static FILE *hooked_fopen(const char *pathname, const char *mode) {
    if (is_sensitive_path(pathname)) {
        errno = ENOENT;
        return nullptr;
    }
    typedef FILE *(*orig_t)(const char *, const char *);
    static orig_t orig = (orig_t)dlsym(RTLD_NEXT, "fopen");
    return orig ? orig(pathname, mode) : nullptr;
}

static int hooked_access(const char *pathname, int mode) {
    if (is_sensitive_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    typedef int (*orig_t)(const char *, int);
    static orig_t orig = (orig_t)dlsym(RTLD_NEXT, "access");
    return orig ? orig(pathname, mode) : -1;
}

static char *hooked_fgets(char *s, int size, FILE *stream) {
    typedef char *(*orig_t)(char *, int, FILE *);
    static orig_t orig = (orig_t)dlsym(RTLD_NEXT, "fgets");
    char *res = orig ? orig(s, size, stream) : nullptr;
    if (res) {
        // Samarkan TracerPid di /proc/self/status
        if (strncmp(res, "TracerPid:", 10) == 0) {
            snprintf(res, size, "TracerPid:\t0\n");
        }
        // Samarkan baris mencurigakan di /proc/self/maps
        if (strstr(res, "frida") || strstr(res, "xposed") ||
            strstr(res, "lsposed") || strstr(res, "kestrel")) {
            snprintf(res, size, "00000000-00000000 ---p 00000000 00:00 0 \n");
        }
    }
    return res;
}

static long hooked_ptrace(int request, pid_t pid, void *addr, void *data) {
    return 0;
}

// ============================================================
// 2. HOOK JNIENV (MENANGKAP PEMANGGILAN JAVA DARI DALAM .SO)
// ============================================================

static jmethodID (*orig_GetMethodID)(JNIEnv *, jclass, const char *, const char *) = nullptr;
static jmethodID (*orig_GetStaticMethodID)(JNIEnv *, jclass, const char *, const char *) = nullptr;
static jboolean (*orig_CallBooleanMethodV)(JNIEnv *, jobject, jmethodID, va_list) = nullptr;
static jint (*orig_CallIntMethodV)(JNIEnv *, jobject, jmethodID, va_list) = nullptr;
static jint (*orig_CallStaticIntMethodV)(JNIEnv *, jclass, jmethodID, va_list) = nullptr;
static jobject (*orig_CallStaticObjectMethodV)(JNIEnv *, jclass, jmethodID, va_list) = nullptr;

static jmethodID hooked_GetMethodID(JNIEnv *env, jclass clazz, const char *name, const char *sig) {
    jmethodID mid = orig_GetMethodID(env, clazz, name, sig);
    if (mid && name) {
        if (strcmp(name, "isInMultiWindowMode") == 0) g_mid_isMultiWindow = mid;
        else if (strcmp(name, "isInPictureInPictureMode") == 0) g_mid_isPiP = mid;
        else if (strcmp(name, "hasWindowFocus") == 0) g_mid_hasWindowFocus = mid;
        else if (strcmp(name, "getLockTaskModeState") == 0) g_mid_getLockTaskState = mid;
        else if (strcmp(name, "isInLockTaskMode") == 0) g_mid_isInLockTask = mid;
        else if (strcmp(name, "hasTransport") == 0) g_mid_hasTransport = mid;
    }
    return mid;
}

static jmethodID hooked_GetStaticMethodID(JNIEnv *env, jclass clazz, const char *name, const char *sig) {
    jmethodID mid = orig_GetStaticMethodID(env, clazz, name, sig);
    if (mid && name) {
        if (strcmp(name, "getInt") == 0) g_mid_getInt = mid;
        else if (strcmp(name, "getString") == 0) g_mid_getString = mid;
        else if (strcmp(name, "isDebuggerConnected") == 0) g_mid_isDebugger = mid;
    }
    return mid;
}

static jboolean hooked_CallBooleanMethodV(JNIEnv *env, jobject obj, jmethodID methodID, va_list args) {
    if (methodID == g_mid_isMultiWindow || methodID == g_mid_isPiP || methodID == g_mid_hasTransport) {
        return JNI_FALSE;
    }
    if (methodID == g_mid_hasWindowFocus || methodID == g_mid_isInLockTask) {
        return JNI_TRUE;
    }
    return orig_CallBooleanMethodV(env, obj, methodID, args);
}

static jint hooked_CallIntMethodV(JNIEnv *env, jobject obj, jmethodID methodID, va_list args) {
    if (methodID == g_mid_getLockTaskState) {
        return 1; // LOCK_TASK_MODE_LOCKED
    }
    return orig_CallIntMethodV(env, obj, methodID, args);
}

static jint hooked_CallStaticIntMethodV(JNIEnv *env, jclass clazz, jmethodID methodID, va_list args) {
    if (methodID == g_mid_getInt) {
        return 0; // development_settings_enabled / adb_enabled -> 0
    }
    return orig_CallStaticIntMethodV(env, clazz, methodID, args);
}

static jobject hooked_CallStaticObjectMethodV(JNIEnv *env, jclass clazz, jmethodID methodID, va_list args) {
    if (methodID == g_mid_getString) {
        return env->NewStringUTF("0");
    }
    return orig_CallStaticObjectMethodV(env, clazz, methodID, args);
}

static void install_jni_hooks(JNIEnv *env) {
    if (g_jni_hooked || !env || !env->functions) return;
    JNINativeInterface *table = const_cast<JNINativeInterface *>(env->functions);
    long page_size = sysconf(_SC_PAGESIZE);
    uintptr_t start = (uintptr_t)table & ~(page_size - 1);
    size_t len = sizeof(JNINativeInterface) + page_size;
    if (mprotect((void *)start, len, PROT_READ | PROT_WRITE) == 0) {
        orig_GetMethodID = table->GetMethodID;
        orig_GetStaticMethodID = table->GetStaticMethodID;
        orig_CallBooleanMethodV = table->CallBooleanMethodV;
        orig_CallIntMethodV = table->CallIntMethodV;
        orig_CallStaticIntMethodV = table->CallStaticIntMethodV;
        orig_CallStaticObjectMethodV = table->CallStaticObjectMethodV;

        table->GetMethodID = hooked_GetMethodID;
        table->GetStaticMethodID = hooked_GetStaticMethodID;
        table->CallBooleanMethodV = hooked_CallBooleanMethodV;
        table->CallIntMethodV = hooked_CallIntMethodV;
        table->CallStaticIntMethodV = hooked_CallStaticIntMethodV;
        table->CallStaticObjectMethodV = hooked_CallStaticObjectMethodV;
        g_jni_hooked = true;
    }
}

// ============================================================
// 3. PLT/GOT PATCHER + DLOPEN INTERCEPTOR
// ============================================================

static void refresh_all_hooks();

static void *hooked_dlopen(const char *filename, int flag) {
    typedef void *(*orig_t)(const char *, int);
    static orig_t orig = (orig_t)dlsym(RTLD_NEXT, "dlopen");
    void *handle = orig ? orig(filename, flag) : nullptr;
    if (handle && filename && !strstr(filename, "libkestrel_native.so")) {
        refresh_all_hooks();
    }
    return handle;
}

static void *hooked_android_dlopen_ext(const char *filename, int flag, const void *extinfo) {
    typedef void *(*orig_t)(const char *, int, const void *);
    static orig_t orig = (orig_t)dlsym(RTLD_NEXT, "android_dlopen_ext");
    void *handle = orig ? orig(filename, flag, extinfo) : nullptr;
    if (handle && filename && !strstr(filename, "libkestrel_native.so")) {
        refresh_all_hooks();
    }
    return handle;
}

struct HookEntry {
    const char *sym_name;
    void *new_func;
};

static HookEntry g_hooks[] = {
    {"__system_property_get", (void *)hooked_system_property_get},
    {"openat",                (void *)hooked_openat},
    {"fopen",                 (void *)hooked_fopen},
    {"access",                (void *)hooked_access},
    {"fgets",                 (void *)hooked_fgets},
    {"ptrace",                (void *)hooked_ptrace},
    {"dlopen",                (void *)hooked_dlopen},
    {"android_dlopen_ext",    (void *)hooked_android_dlopen_ext},
};

static void patch_got_slot(void **got_addr, void *new_func) {
    if (!got_addr || *got_addr == new_func) return;
    long page_size = sysconf(_SC_PAGESIZE);
    uintptr_t page_start = (uintptr_t)got_addr & ~(page_size - 1);
    if (mprotect((void *)page_start, page_size, PROT_READ | PROT_WRITE) == 0) {
        *got_addr = new_func;
        __builtin___clear_cache((char *)got_addr, (char *)got_addr + sizeof(void *));
    }
}

static int phdr_callback(struct dl_phdr_info *info, size_t size, void *data) {
    if (!info->dlpi_name || info->dlpi_name[0] == '\0') return 0;
    if (strstr(info->dlpi_name, "libkestrel_native.so") ||
        strncmp(info->dlpi_name, "/system/", 8) == 0 ||
        strncmp(info->dlpi_name, "/apex/", 6) == 0 ||
        strncmp(info->dlpi_name, "/vendor/", 8) == 0) {
        return 0;
    }

    ElfW(Addr) base = info->dlpi_addr;
    const ElfW(Dyn) *dyn = nullptr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = (const ElfW(Dyn) *)(base + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    const ElfW(Sym) *symtab = nullptr;
    const char *strtab = nullptr;
    uintptr_t jmprel = 0;
    size_t pltrelsz = 0;
    int pltrel_type = 0;

    for (; dyn->d_tag != DT_NULL; dyn++) {
        switch (dyn->d_tag) {
            case DT_SYMTAB:   symtab = (const ElfW(Sym) *)(base + dyn->d_un.d_ptr); break;
            case DT_STRTAB:   strtab = (const char *)(base + dyn->d_un.d_ptr); break;
            case DT_JMPREL:   jmprel = base + dyn->d_un.d_ptr; break;
            case DT_PLTRELSZ: pltrelsz = dyn->d_un.d_val; break;
            case DT_PLTREL:   pltrel_type = dyn->d_un.d_val; break;
        }
    }
    if (!symtab || !strtab || !jmprel || !pltrelsz) return 0;

    size_t hook_count = sizeof(g_hooks) / sizeof(g_hooks[0]);
    if (pltrel_type == DT_RELA) {
        const ElfW(Rela) *rela = (const ElfW(Rela) *)jmprel;
        size_t count = pltrelsz / sizeof(ElfW(Rela));
        for (size_t i = 0; i < count; i++) {
            uint32_t sym_idx = ELF64_R_SYM(rela[i].r_info);
            const char *name = strtab + symtab[sym_idx].st_name;
            for (size_t h = 0; h < hook_count; h++) {
                if (strcmp(name, g_hooks[h].sym_name) == 0) {
                    patch_got_slot((void **)(base + rela[i].r_offset), g_hooks[h].new_func);
                }
            }
        }
    } else if (pltrel_type == DT_REL) {
        const ElfW(Rel) *rel = (const ElfW(Rel) *)jmprel;
        size_t count = pltrelsz / sizeof(ElfW(Rel));
        for (size_t i = 0; i < count; i++) {
            uint32_t sym_idx = ELF32_R_SYM(rel[i].r_info);
            const char *name = strtab + symtab[sym_idx].st_name;
            for (size_t h = 0; h < hook_count; h++) {
                if (strcmp(name, g_hooks[h].sym_name) == 0) {
                    patch_got_slot((void **)(base + rel[i].r_offset), g_hooks[h].new_func);
                }
            }
        }
    }
    return 0;
}

static void refresh_all_hooks() {
    pthread_mutex_lock(&g_hook_lock);
    dl_iterate_phdr(phdr_callback, nullptr);
    pthread_mutex_unlock(&g_hook_lock);
}

extern "C" JNIEXPORT void JNICALL
Java_com_kestrel_bypass_ExamBypass_nativeRefreshHooks(JNIEnv *env, jclass clazz) {
    install_jni_hooks(env);
    refresh_all_hooks();
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env = nullptr;
    if (vm && vm->GetEnv((void **)&env, JNI_VERSION_1_6) == JNI_OK && env) {
        install_jni_hooks(env);
    }
    refresh_all_hooks();
    return JNI_VERSION_1_6;
}
