#define _CRT_SECURE_NO_WARNINGS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <sddl.h>
#include <aclapi.h>
#include <conio.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#endif

#define APP_NAME                  "KorneevIDS"
#define SCAN_INTERVAL_MS          10000
#define DEDUP_CAPACITY            1024
#define RECENT_ALERTS             8
#define MAX_EVENT_ALERTS_PER_SCAN 25
#define FAILED_LOGON_THRESHOLD    10
#define LOG_MAX_BYTES             (5u * 1024u * 1024u)
#define MAX_POPUPS                3
#define EVENT_BUFFER_INITIAL      (64 * 1024)
#define EVENT_BUFFER_MAX          (1024 * 1024)
#define SOURCE_NAME_MAX           64

#define COOLDOWN_ONCE             0u
#define COOLDOWN_RESOURCE         (30u * 60u)
#define COOLDOWN_DEFENDER         (60u * 60u)
#define COOLDOWN_BRUTE            (10u * 60u)
#define COOLDOWN_MULTI            (15u * 60u)

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

typedef enum { SEV_INFO, SEV_FAIBLE, SEV_MOYEN, SEV_ELEVE, SEV_CRITIQUE } Severity;

static const char *const k_sev_name[] = { "INFO", "FAIBLE", "MOYEN", "ELEVE", "CRITIQUE" };
static const WORD k_sev_color[] = {
    FOREGROUND_GREEN | FOREGROUND_BLUE,
    FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY,
    FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY,
    FOREGROUND_RED | FOREGROUND_INTENSITY,
    BACKGROUND_RED | FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY
};

typedef struct { char key[128]; uint64_t last; int used; } DedupEntry;
typedef struct { char ts[40]; Severity sev; char msg[200]; } RecentAlert;
typedef struct { DWORD pid; DWORD ppid; char name[MAX_PATH]; } ProcInfo;
typedef struct { ProcInfo *items; size_t count; size_t cap; } ProcList;

typedef struct {
    const char *name;
    const char *dir;
    const char *alt_dir;
    int single_instance;
} SystemBinary;

typedef struct { const char *name; Severity sev; } ToolSignature;
typedef struct { DWORD id; Severity sev; const char *desc; } EventRule;

typedef struct {
    const char *name;
    const EventRule *rules;
    size_t rule_count;
    DWORD next_record;
    int initialized;
    int available;
} EventChannel;

typedef struct {
    unsigned long long scans;
    DWORD last_scan_ms;
    unsigned processes, new_processes, suspicious_processes;
    unsigned connections, established, listening, watched_connections;
    unsigned long long windows_events, security_events, alerts_total;
    int elevated;
} Stats;

typedef DWORD (WINAPI *GetExtendedTcpTable_t)(PVOID, PDWORD, BOOL, ULONG, TCP_TABLE_CLASS, ULONG);
typedef BOOL (WINAPI *SetDefaultDllDirectories_t)(DWORD);

static const char *const k_allowlist[] = {
    "discord.exe", "discordcanary.exe", "discordptb.exe",
    "powershell.exe", "pwsh.exe", "powershell_ise.exe",
    "cmd.exe", "conhost.exe", "WindowsTerminal.exe",
    "explorer.exe", "svchost.exe", "lsass.exe", "csrss.exe",
    "winlogon.exe", "services.exe", "smss.exe", "wininit.exe",
    "taskhostw.exe", "RuntimeBroker.exe", "SearchHost.exe",
    "StartMenuExperienceHost.exe", "ShellExperienceHost.exe",
    "dwm.exe", "System", "Registry", "MsMpEng.exe",
    "SecurityHealthService.exe", "SecurityHealthSystray.exe",
    "OneDrive.exe", "steam.exe", "steamwebhelper.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe",
    "Code.exe", "devenv.exe", "notepad.exe", "notepad++.exe",
    "Teams.exe", "ms-teams.exe", "Spotify.exe", "obs64.exe"
};

static const ToolSignature k_tools[] = {
    { "mimikatz.exe", SEV_ELEVE },  { "lazagne.exe", SEV_ELEVE },
    { "rubeus.exe", SEV_ELEVE },    { "nanodump.exe", SEV_ELEVE },
    { "pwdump.exe", SEV_ELEVE },    { "meterpreter.exe", SEV_ELEVE },
    { "keylogger.exe", SEV_ELEVE }, { "cryptolocker.exe", SEV_ELEVE },
    { "psexec.exe", SEV_MOYEN },    { "paexec.exe", SEV_MOYEN },
    { "procdump.exe", SEV_MOYEN },  { "nc.exe", SEV_MOYEN },
    { "ncat.exe", SEV_MOYEN },      { "netcat.exe", SEV_MOYEN }
};

static const SystemBinary k_system_bins[] = {
    { "lsass.exe",     "System32", NULL,       1 },
    { "services.exe",  "System32", NULL,       1 },
    { "wininit.exe",   "System32", NULL,       1 },
    { "lsaiso.exe",    "System32", NULL,       1 },
    { "csrss.exe",     "System32", NULL,       0 },
    { "winlogon.exe",  "System32", NULL,       0 },
    { "smss.exe",      "System32", NULL,       0 },
    { "svchost.exe",   "System32", "SysWOW64", 0 },
    { "taskhostw.exe", "System32", NULL,       0 },
    { "explorer.exe",  "",         NULL,       0 }
};

static const char *const k_lookalike_exceptions[] = { "taskhost.exe", "taskhostex.exe" };

static const unsigned k_watched_ports[] = { 1337, 4444, 5555, 6666, 6667, 12345, 31337, 54321 };

static const EventRule k_rules_security[] = {
    { 1102, SEV_ELEVE,  "Journal d'audit Security efface" },
    { 4625, SEV_INFO,   "Echec d'ouverture de session" },
    { 4697, SEV_ELEVE,  "Service installe sur le systeme" },
    { 4698, SEV_MOYEN,  "Tache planifiee creee" },
    { 4719, SEV_ELEVE,  "Politique d'audit systeme modifiee" },
    { 4720, SEV_MOYEN,  "Compte utilisateur cree" },
    { 4726, SEV_MOYEN,  "Compte utilisateur supprime" },
    { 4728, SEV_MOYEN,  "Membre ajoute a un groupe global de securite" },
    { 4732, SEV_MOYEN,  "Membre ajoute a un groupe local de securite" },
    { 4740, SEV_MOYEN,  "Compte utilisateur verrouille" },
    { 4756, SEV_MOYEN,  "Membre ajoute a un groupe universel de securite" },
    { 4964, SEV_FAIBLE, "Groupes speciaux attribues a une nouvelle session" }
};
static const EventRule k_rules_system[] = {
    { 12,   SEV_INFO,   "Demarrage du systeme" },
    { 13,   SEV_INFO,   "Arret du systeme" },
    { 41,   SEV_MOYEN,  "Redemarrage sans arret propre (Kernel-Power)" },
    { 104,  SEV_ELEVE,  "Journal d'evenements efface" },
    { 1074, SEV_INFO,   "Arret/redemarrage demande" },
    { 6005, SEV_INFO,   "Service du journal d'evenements demarre" },
    { 6006, SEV_INFO,   "Service du journal d'evenements arrete" },
    { 6008, SEV_MOYEN,  "Arret precedent inattendu" },
    { 7034, SEV_MOYEN,  "Service arrete de facon inattendue" },
    { 7040, SEV_FAIBLE, "Type de demarrage d'un service modifie" },
    { 7045, SEV_ELEVE,  "Nouveau service installe" }
};
static const EventRule k_rules_application[] = {
    { 1000,  SEV_FAIBLE, "Plantage d'application" },
    { 1001,  SEV_INFO,   "Rapport d'erreurs Windows" },
    { 1026,  SEV_FAIBLE, "Plantage d'application .NET" },
    { 11707, SEV_INFO,   "Installation de produit (MSI)" },
    { 11724, SEV_INFO,   "Desinstallation de produit (MSI)" }
};

static const char k_admin_dir_sddl[] = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)";

static Stats g_stats;
static char g_status[160] = "Initialisation";
static char g_log_status[200] = "";
static char g_log_file[MAX_PATH];
static char g_windir[MAX_PATH];
static char g_sysdir[MAX_PATH];
static HANDLE g_out;
static WORD g_default_attr = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
static COORD g_countdown_pos;
static volatile LONG g_running = 1;
static volatile LONG g_popups = 0;
static GetExtendedTcpTable_t p_GetExtendedTcpTable;

static DedupEntry g_dedup[DEDUP_CAPACITY];
static RecentAlert g_recent[RECENT_ALERTS];
static size_t g_recent_head, g_recent_count;

static ProcList g_procs_a, g_procs_b;
static ProcList *g_procs = &g_procs_a;
static ProcList *g_prev_procs = &g_procs_b;
static int g_have_prev_snapshot = 0;

static BYTE *g_evbuf;
static DWORD g_evbuf_size;
static unsigned g_failed_logons_scan;

static EventChannel g_channels[] = {
    { "System",      k_rules_system,      ARRAY_LEN(k_rules_system),      0, 0, 0 },
    { "Application", k_rules_application, ARRAY_LEN(k_rules_application), 0, 0, 0 },
    { "Security",    k_rules_security,    ARRAY_LEN(k_rules_security),    0, 0, 0 }
};

static void str_copy(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    snprintf(dst, cap, "%s", src ? src : "");
}

static void sanitize(char *s) {
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7F) *s = '?';
    }
}

static int equals_i(const char *a, const char *b) { return _stricmp(a, b) == 0; }

static uint64_t now_sec(void) { return GetTickCount64() / 1000ULL; }

static void format_systemtime(const SYSTEMTIME *st, char *out, size_t cap) {
    snprintf(out, cap, "%04u-%02u-%02u %02u:%02u:%02u",
             (unsigned)st->wYear, (unsigned)st->wMonth, (unsigned)st->wDay,
             (unsigned)st->wHour, (unsigned)st->wMinute, (unsigned)st->wSecond);
}

static void timestamp(char *out, size_t cap) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    format_systemtime(&st, out, cap);
}

static void unix_to_local(DWORD t, char *out, size_t cap) {
    ULARGE_INTEGER u;
    FILETIME ft, lft;
    SYSTEMTIME st;
    u.QuadPart = (ULONGLONG)t * 10000000ULL + 116444736000000000ULL;
    ft.dwLowDateTime = u.LowPart;
    ft.dwHighDateTime = u.HighPart;
    if (FileTimeToLocalFileTime(&ft, &lft) && FileTimeToSystemTime(&lft, &st))
        format_systemtime(&st, out, cap);
    else
        str_copy(out, cap, "?");
}

static void set_status(const char *s) { str_copy(g_status, sizeof(g_status), s); }

static void harden_dll_loading(void) {
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    SetDefaultDllDirectories_t set_dirs = NULL;
    if (k32)
        set_dirs = (SetDefaultDllDirectories_t)(void (*)(void))GetProcAddress(k32, "SetDefaultDllDirectories");
    if (set_dirs) set_dirs(0x00000800);
    SetDllDirectoryA("");
}

static void load_iphlpapi(void) {
    char path[MAX_PATH * 2];
    HMODULE h;
    if (!g_sysdir[0]) return;
    snprintf(path, sizeof(path), "%s\\iphlpapi.dll", g_sysdir);
    h = LoadLibraryA(path);
    if (h)
        p_GetExtendedTcpTable = (GetExtendedTcpTable_t)(void (*)(void))GetProcAddress(h, "GetExtendedTcpTable");
}

static void set_color(WORD a) { SetConsoleTextAttribute(g_out, a); }
static void reset_color(void) { set_color(g_default_attr); }

static int console_width(void) {
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(g_out, &csbi))
        return csbi.srWindow.Right - csbi.srWindow.Left + 1;
    return 80;
}

static void clear_screen(void) {
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    COORD origin = { 0, 0 };
    DWORD written;
    if (!GetConsoleScreenBufferInfo(g_out, &csbi)) return;
    DWORD cells = (DWORD)csbi.dwSize.X * (DWORD)csbi.dwSize.Y;
    FillConsoleOutputCharacterA(g_out, ' ', cells, origin, &written);
    FillConsoleOutputAttribute(g_out, g_default_attr, cells, origin, &written);
    SetConsoleCursorPosition(g_out, origin);
}

static void show_cursor(BOOL visible) {
    CONSOLE_CURSOR_INFO ci;
    if (GetConsoleCursorInfo(g_out, &ci)) {
        ci.bVisible = visible;
        SetConsoleCursorInfo(g_out, &ci);
    }
}

static int owner_is_trusted(const char *path) {
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    int ok = 0;
    if (GetNamedSecurityInfoA(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                              &owner, NULL, NULL, NULL, &sd) == ERROR_SUCCESS) {
        ok = owner && (IsWellKnownSid(owner, WinLocalSystemSid) ||
                       IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
        LocalFree(sd);
    }
    return ok;
}

static int is_plain_directory(const char *path) {
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) &&
           !(a & FILE_ATTRIBUTE_REPARSE_POINT);
}

static int prepare_admin_dir(const char *dir) {
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    PACL dacl = NULL;
    BOOL present = FALSE, defaulted = FALSE;
    int ok = 0;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(k_admin_dir_sddl, SDDL_REVISION_1, &sd, NULL))
        return 0;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    if (CreateDirectoryA(dir, &sa)) {
        ok = 1;
    } else if (GetLastError() == ERROR_ALREADY_EXISTS && is_plain_directory(dir) && owner_is_trusted(dir)) {
        if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present &&
            SetNamedSecurityInfoA((LPSTR)dir, SE_FILE_OBJECT,
                                  DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                  NULL, NULL, dacl, NULL) == ERROR_SUCCESS)
            ok = 1;
    }
    LocalFree(sd);
    return ok;
}

static int prepare_user_dir(const char *dir) {
    if (!CreateDirectoryA(dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return 0;
    return is_plain_directory(dir);
}

static HANDLE open_log_handle(ULONGLONG *size) {
    BY_HANDLE_FILE_INFORMATION fi;
    HANDLE h = CreateFileA(g_log_file, FILE_APPEND_DATA | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return h;
    if (!GetFileInformationByHandle(h, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
        fi.nNumberOfLinks != 1) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    if (size) *size = ((ULONGLONG)fi.nFileSizeHigh << 32) | fi.nFileSizeLow;
    return h;
}

static void disable_log(const char *reason) {
    snprintf(g_log_status, sizeof(g_log_status), "desactive (%s)", reason);
    g_log_file[0] = '\0';
}

static void init_log_path(int elevated) {
    char base[MAX_PATH], dir[MAX_PATH];
    const char *var = elevated ? "ProgramData" : "LOCALAPPDATA";
    DWORD n = GetEnvironmentVariableA(var, base, sizeof(base));
    HANDLE h;

    if (!n || n >= sizeof(base)) { disable_log("variable d'environnement absente"); return; }
    if (snprintf(dir, sizeof(dir), "%s\\%s", base, APP_NAME) >= (int)sizeof(dir) ||
        snprintf(g_log_file, sizeof(g_log_file), "%s\\alerts.log", dir) >= (int)sizeof(g_log_file)) {
        disable_log("chemin trop long");
        return;
    }
    if (!(elevated ? prepare_admin_dir(dir) : prepare_user_dir(dir))) {
        disable_log(elevated ? "dossier non fiable : supprimez-le puis relancez" : "dossier inaccessible");
        return;
    }
    h = open_log_handle(NULL);
    if (h == INVALID_HANDLE_VALUE) { disable_log("fichier inaccessible ou lien suspect"); return; }
    CloseHandle(h);
    str_copy(g_log_status, sizeof(g_log_status), g_log_file);
}

static void log_line(const char *ts, Severity sev, const char *msg) {
    char line[1200];
    ULONGLONG size = 0;
    DWORD written;
    HANDLE h;
    int len;

    if (!g_log_file[0]) return;
    h = open_log_handle(&size);
    if (h != INVALID_HANDLE_VALUE && size >= LOG_MAX_BYTES) {
        char old[MAX_PATH + 4];
        CloseHandle(h);
        snprintf(old, sizeof(old), "%s.1", g_log_file);
        MoveFileExA(g_log_file, old, MOVEFILE_REPLACE_EXISTING);
        h = open_log_handle(NULL);
    }
    if (h == INVALID_HANDLE_VALUE) { disable_log("fichier devenu inaccessible ou lien suspect"); return; }

    len = snprintf(line, sizeof(line), "[%s] [%s] %s\r\n", ts, k_sev_name[sev], msg);
    if (len < 0) len = 0;
    if (len >= (int)sizeof(line)) {
        len = (int)sizeof(line) - 1;
        line[len - 2] = '\r';
        line[len - 1] = '\n';
    }
    WriteFile(h, line, (DWORD)len, &written, NULL);
    CloseHandle(h);
}

static int dedup_should_fire(const char *key, unsigned cooldown) {
    uint64_t now = now_sec();
    size_t free_slot = SIZE_MAX, oldest = 0;
    for (size_t i = 0; i < DEDUP_CAPACITY; ++i) {
        DedupEntry *e = &g_dedup[i];
        if (!e->used) {
            if (free_slot == SIZE_MAX) free_slot = i;
            continue;
        }
        if (strcmp(e->key, key) == 0) {
            if (cooldown == COOLDOWN_ONCE || now - e->last < cooldown) return 0;
            e->last = now;
            return 1;
        }
        if (e->last < g_dedup[oldest].last) oldest = i;
    }
    size_t slot = (free_slot != SIZE_MAX) ? free_slot : oldest;
    str_copy(g_dedup[slot].key, sizeof(g_dedup[slot].key), key);
    g_dedup[slot].last = now;
    g_dedup[slot].used = 1;
    return 1;
}

static DWORD WINAPI popup_thread(LPVOID param) {
    MessageBoxA(NULL, (const char *)param, "Korneev IDS - ALERTE CRITIQUE",
                MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND);
    free(param);
    InterlockedDecrement(&g_popups);
    return 0;
}

static void show_popup_async(const char *msg) {
    if (InterlockedIncrement(&g_popups) > MAX_POPUPS) {
        InterlockedDecrement(&g_popups);
        return;
    }
    char *copy = _strdup(msg);
    HANDLE t = copy ? CreateThread(NULL, 0, popup_thread, copy, 0, NULL) : NULL;
    if (t) {
        CloseHandle(t);
    } else {
        free(copy);
        InterlockedDecrement(&g_popups);
    }
}

static void emit_alert(Severity sev, char *msg) {
    char ts[40];
    sanitize(msg);
    timestamp(ts, sizeof(ts));
    log_line(ts, sev, msg);
    ++g_stats.alerts_total;
    if (sev >= SEV_FAIBLE) {
        RecentAlert *r = &g_recent[g_recent_head];
        str_copy(r->ts, sizeof(r->ts), ts);
        r->sev = sev;
        str_copy(r->msg, sizeof(r->msg), msg);
        g_recent_head = (g_recent_head + 1) % RECENT_ALERTS;
        if (g_recent_count < RECENT_ALERTS) ++g_recent_count;
    }
    if (sev == SEV_CRITIQUE) show_popup_async(msg);
}

static void raise_alert(const char *key, unsigned cooldown, Severity sev, const char *fmt, ...) {
    char msg[1024];
    va_list ap;
    if (key && !dedup_should_fire(key, cooldown)) return;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    emit_alert(sev, msg);
}

static int cmp_proc(const void *a, const void *b) {
    DWORD x = ((const ProcInfo *)a)->pid, y = ((const ProcInfo *)b)->pid;
    return (x > y) - (x < y);
}

static int take_process_snapshot(ProcList *list) {
    PROCESSENTRY32 pe;
    HANDLE snap;
    list->count = 0;
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (list->count == list->cap) {
                size_t nc = list->cap ? list->cap * 2 : 512;
                ProcInfo *p = (ProcInfo *)realloc(list->items, nc * sizeof(ProcInfo));
                if (!p) break;
                list->items = p;
                list->cap = nc;
            }
            ProcInfo *pi = &list->items[list->count++];
            pi->pid = pe.th32ProcessID;
            pi->ppid = pe.th32ParentProcessID;
            str_copy(pi->name, sizeof(pi->name), pe.szExeFile);
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    if (list->count) qsort(list->items, list->count, sizeof(ProcInfo), cmp_proc);
    return 1;
}

static const ProcInfo *find_proc(const ProcList *list, DWORD pid) {
    ProcInfo key;
    key.pid = pid;
    if (!list->count) return NULL;
    return (const ProcInfo *)bsearch(&key, list->items, list->count, sizeof(ProcInfo), cmp_proc);
}

static const char *proc_name(DWORD pid) {
    const ProcInfo *p = find_proc(g_procs, pid);
    return p ? p->name : "inconnu";
}

static int get_process_path(DWORD pid, char *out, DWORD cap) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    DWORD n = cap;
    BOOL ok;
    out[0] = '\0';
    if (!h) return 0;
    ok = QueryFullProcessImageNameA(h, 0, out, &n);
    CloseHandle(h);
    if (!ok) out[0] = '\0';
    return ok ? 1 : 0;
}

static const ToolSignature *find_tool(const char *name) {
    for (size_t i = 0; i < ARRAY_LEN(k_tools); ++i)
        if (equals_i(name, k_tools[i].name)) return &k_tools[i];
    return NULL;
}

static int find_system_bin(const char *name) {
    for (size_t i = 0; i < ARRAY_LEN(k_system_bins); ++i)
        if (equals_i(name, k_system_bins[i].name)) return (int)i;
    return -1;
}

static int path_matches(const char *path, const char *subdir, const char *name) {
    char expected[MAX_PATH * 2];
    if (subdir[0]) snprintf(expected, sizeof(expected), "%s\\%s\\%s", g_windir, subdir, name);
    else           snprintf(expected, sizeof(expected), "%s\\%s", g_windir, name);
    return equals_i(path, expected);
}

static int system_path_ok(const SystemBinary *b, const char *path) {
    if (!g_windir[0]) return 1;
    if (path_matches(path, b->dir, b->name)) return 1;
    return b->alt_dir && path_matches(path, b->alt_dir, b->name);
}

static int name_distance(const char *a, const char *b) {
    int d[64][64];
    size_t n = strlen(a), m = strlen(b);
    if (n >= 64 || m >= 64) return 99;
    for (size_t i = 0; i <= n; ++i) d[i][0] = (int)i;
    for (size_t j = 0; j <= m; ++j) d[0][j] = (int)j;
    for (size_t i = 1; i <= n; ++i) {
        for (size_t j = 1; j <= m; ++j) {
            int ca = tolower((unsigned char)a[i - 1]), cb = tolower((unsigned char)b[j - 1]);
            int v = d[i - 1][j - 1] + (ca != cb);
            if (d[i - 1][j] + 1 < v) v = d[i - 1][j] + 1;
            if (d[i][j - 1] + 1 < v) v = d[i][j - 1] + 1;
            if (i > 1 && j > 1 && ca == tolower((unsigned char)b[j - 2]) &&
                tolower((unsigned char)a[i - 2]) == cb && d[i - 2][j - 2] + 1 < v)
                v = d[i - 2][j - 2] + 1;
            d[i][j] = v;
        }
    }
    return d[n][m];
}

static const char *lookalike_of(const char *name) {
    if (strlen(name) < 7) return NULL;
    for (size_t i = 0; i < ARRAY_LEN(k_lookalike_exceptions); ++i)
        if (equals_i(name, k_lookalike_exceptions[i])) return NULL;
    for (size_t i = 0; i < ARRAY_LEN(k_system_bins); ++i)
        if (name_distance(name, k_system_bins[i].name) == 1) return k_system_bins[i].name;
    return NULL;
}

static void scan_processes(void) {
    unsigned counts[ARRAY_LEN(k_system_bins)] = { 0 };
    char path[MAX_PATH];

    ProcList *tmp = g_prev_procs;
    g_prev_procs = g_procs;
    g_procs = tmp;
    if (!take_process_snapshot(g_procs)) {
        set_status("Erreur : enumeration des processus impossible");
        return;
    }

    g_stats.processes = (unsigned)g_procs->count;
    g_stats.new_processes = 0;
    g_stats.suspicious_processes = 0;

    for (size_t i = 0; i < g_procs->count; ++i) {
        const ProcInfo *p = &g_procs->items[i];
        int bin = find_system_bin(p->name);
        if (bin >= 0) ++counts[bin];
        if (p->pid == 0 || p->pid == 4) continue;

        const ProcInfo *prev = find_proc(g_prev_procs, p->pid);
        int is_new = !g_have_prev_snapshot || !prev || !equals_i(prev->name, p->name);
        if (!is_new) {
            if (find_tool(p->name) || (bin < 0 && lookalike_of(p->name))) ++g_stats.suspicious_processes;
            continue;
        }
        if (g_have_prev_snapshot) ++g_stats.new_processes;

        char key[128];
        const ToolSignature *tool = find_tool(p->name);
        if (tool) {
            ++g_stats.suspicious_processes;
            get_process_path(p->pid, path, sizeof(path));
            snprintf(key, sizeof(key), "TOOL|%lu|%.100s", p->pid, p->name);
            raise_alert(key, COOLDOWN_ONCE, tool->sev,
                        "Outil sensible detecte : %s | PID %lu | parent %lu (%s) | Chemin : %s. Verification humaine requise.",
                        p->name, p->pid, p->ppid, proc_name(p->ppid), path[0] ? path : "indisponible");
        }

        if (bin >= 0) {
            if (get_process_path(p->pid, path, sizeof(path)) && !system_path_ok(&k_system_bins[bin], path)) {
                snprintf(key, sizeof(key), "MASQ|%lu|%.100s", p->pid, p->name);
                raise_alert(key, COOLDOWN_ONCE, SEV_CRITIQUE,
                            "Processus systeme dans un emplacement inattendu : %s | PID %lu | Chemin : %s",
                            p->name, p->pid, path);
            }
        } else {
            const char *orig = lookalike_of(p->name);
            if (orig) {
                ++g_stats.suspicious_processes;
                get_process_path(p->pid, path, sizeof(path));
                snprintf(key, sizeof(key), "LOOK|%lu|%.100s", p->pid, p->name);
                raise_alert(key, COOLDOWN_ONCE, SEV_MOYEN,
                            "Nom imitant un binaire systeme : %s (ressemble a %s) | PID %lu | Chemin : %s",
                            p->name, orig, p->pid, path[0] ? path : "indisponible");
            }
        }
    }

    for (size_t b = 0; b < ARRAY_LEN(k_system_bins); ++b) {
        if (k_system_bins[b].single_instance && counts[b] > 1) {
            char key[64];
            snprintf(key, sizeof(key), "MULTI|%s", k_system_bins[b].name);
            raise_alert(key, COOLDOWN_MULTI, SEV_ELEVE,
                        "%u instances de %s alors qu'une seule est attendue.",
                        counts[b], k_system_bins[b].name);
        }
    }
    g_have_prev_snapshot = 1;
}

static int is_allowlisted(const char *name) {
    for (size_t i = 0; i < ARRAY_LEN(k_allowlist); ++i)
        if (equals_i(name, k_allowlist[i])) return 1;
    return 0;
}

static int is_watched_port(unsigned port) {
    for (size_t i = 0; i < ARRAY_LEN(k_watched_ports); ++i)
        if (k_watched_ports[i] == port) return 1;
    return 0;
}

static const char *tcp_state_name(DWORD s) {
    switch (s) {
        case MIB_TCP_STATE_LISTEN:     return "ecoute";
        case MIB_TCP_STATE_ESTAB:      return "etablie";
        case MIB_TCP_STATE_SYN_SENT:   return "SYN envoye";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
        default:                       return "autre";
    }
}

static void handle_connection(int af, const void *laddr, DWORD lport_raw,
                              const void *raddr, DWORD rport_raw, DWORD state, DWORD pid) {
    char lip[INET6_ADDRSTRLEN] = "?", rip[INET6_ADDRSTRLEN] = "?", key[128];
    unsigned lport = ntohs((u_short)lport_raw);
    unsigned rport = (state == MIB_TCP_STATE_LISTEN) ? 0 : ntohs((u_short)rport_raw);

    ++g_stats.connections;
    if (state == MIB_TCP_STATE_LISTEN) ++g_stats.listening;
    else if (state == MIB_TCP_STATE_ESTAB) ++g_stats.established;

    if (!is_watched_port(lport) && !(rport && is_watched_port(rport))) return;
    ++g_stats.watched_connections;
    if (pid == 0) return;

    const char *name = proc_name(pid);
    if (is_allowlisted(name)) return;

    if (!inet_ntop(af, (void *)laddr, lip, sizeof(lip))) str_copy(lip, sizeof(lip), "?");
    if (!inet_ntop(af, (void *)raddr, rip, sizeof(rip))) str_copy(rip, sizeof(rip), "?");
    snprintf(key, sizeof(key), "TCP|%lu|%u|%u", pid, lport, rport);
    raise_alert(key, COOLDOWN_ONCE, SEV_FAIBLE,
                "Connexion TCP sur port surveille (%s) | %s | PID %lu | %s:%u -> %s:%u. Un port seul ne prouve pas une infection.",
                tcp_state_name(state), name, pid, lip, lport, rip, rport);
}

static void scan_tcp_family(ULONG af) {
    void *table = NULL;
    DWORD size = 0, rc = ERROR_INSUFFICIENT_BUFFER;
    if (!p_GetExtendedTcpTable) return;
    for (int attempt = 0; attempt < 4; ++attempt) {
        rc = p_GetExtendedTcpTable(table, &size, FALSE, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if (rc != ERROR_INSUFFICIENT_BUFFER) break;
        free(table);
        table = size ? malloc(size) : NULL;
        if (!table) { rc = ERROR_NOT_ENOUGH_MEMORY; break; }
    }
    if (rc == NO_ERROR && table) {
        if (af == AF_INET) {
            MIB_TCPTABLE_OWNER_PID *t = (MIB_TCPTABLE_OWNER_PID *)table;
            DWORD max = (DWORD)((size - offsetof(MIB_TCPTABLE_OWNER_PID, table)) / sizeof(MIB_TCPROW_OWNER_PID));
            DWORD count = t->dwNumEntries < max ? t->dwNumEntries : max;
            for (DWORD i = 0; i < count; ++i) {
                MIB_TCPROW_OWNER_PID *r = &t->table[i];
                handle_connection(AF_INET, &r->dwLocalAddr, r->dwLocalPort,
                                  &r->dwRemoteAddr, r->dwRemotePort, r->dwState, r->dwOwningPid);
            }
        } else {
            MIB_TCP6TABLE_OWNER_PID *t = (MIB_TCP6TABLE_OWNER_PID *)table;
            DWORD max = (DWORD)((size - offsetof(MIB_TCP6TABLE_OWNER_PID, table)) / sizeof(MIB_TCP6ROW_OWNER_PID));
            DWORD count = t->dwNumEntries < max ? t->dwNumEntries : max;
            for (DWORD i = 0; i < count; ++i) {
                MIB_TCP6ROW_OWNER_PID *r = &t->table[i];
                handle_connection(AF_INET6, r->ucLocalAddr, r->dwLocalPort,
                                  r->ucRemoteAddr, r->dwRemotePort, r->dwState, r->dwOwningPid);
            }
        }
    }
    free(table);
}

static void scan_connections(void) {
    g_stats.connections = g_stats.established = g_stats.listening = g_stats.watched_connections = 0;
    scan_tcp_family(AF_INET);
    scan_tcp_family(AF_INET6);
}

static const EventRule *find_rule(const EventChannel *ch, DWORD id) {
    for (size_t i = 0; i < ch->rule_count; ++i)
        if (ch->rules[i].id == id) return &ch->rules[i];
    return NULL;
}

static void handle_event(EventChannel *ch, const EVENTLOGRECORD *rec, unsigned *alerts, unsigned *skipped) {
    DWORD id = rec->EventID & 0xFFFF;
    const EventRule *rule = find_rule(ch, id);
    int is_security = equals_i(ch->name, "Security");
    char when[40];
    if (!rule) return;

    ++g_stats.windows_events;
    if (is_security) ++g_stats.security_events;
    if (is_security && id == 4625) ++g_failed_logons_scan;

    if (*alerts >= MAX_EVENT_ALERTS_PER_SCAN) { ++*skipped; return; }
    ++*alerts;

    const char *source = (const char *)(rec + 1);
    size_t avail = rec->Length - sizeof(EVENTLOGRECORD);
    size_t len = 0;
    while (len < avail && len < SOURCE_NAME_MAX && source[len]) ++len;

    unix_to_local(rec->TimeGenerated, when, sizeof(when));
    raise_alert(NULL, 0, rule->sev,
                "Evenement Windows | %s | Journal=%s ID=%lu Source=%.*s Enregistrement=%lu Date=%s",
                rule->desc, ch->name, id, (int)len, source, rec->RecordNumber, when);
}

static void scan_event_channel(EventChannel *ch, unsigned *alerts, unsigned *skipped) {
    HANDLE h = OpenEventLogA(NULL, ch->name);
    DWORD oldest = 0, count = 0, end;
    if (!h) { ch->available = 0; return; }
    ch->available = 1;

    if (!GetOldestEventLogRecord(h, &oldest) || !GetNumberOfEventLogRecords(h, &count)) {
        CloseEventLog(h);
        return;
    }
    end = oldest + count;

    if (!ch->initialized) {
        ch->next_record = end;
        ch->initialized = 1;
        CloseEventLog(h);
        return;
    }
    if (ch->next_record > end || ch->next_record < oldest)
        ch->next_record = oldest;
    if (count == 0 || ch->next_record == end) {
        CloseEventLog(h);
        return;
    }

    DWORD flags = EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ;
    for (;;) {
        DWORD read = 0, needed = 0;
        if (!ReadEventLogA(h, flags, ch->next_record, g_evbuf, g_evbuf_size, &read, &needed)) {
            DWORD err = GetLastError();
            if (err == ERROR_INSUFFICIENT_BUFFER && needed > g_evbuf_size && needed <= EVENT_BUFFER_MAX) {
                BYTE *nb = (BYTE *)realloc(g_evbuf, needed);
                if (!nb) break;
                g_evbuf = nb;
                g_evbuf_size = needed;
                continue;
            }
            if (err == ERROR_INVALID_PARAMETER && (flags & EVENTLOG_SEEK_READ))
                ch->next_record = end;
            break;
        }
        if (read == 0 || read > g_evbuf_size) break;
        flags = EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ;

        size_t off = 0;
        while (read - off >= sizeof(EVENTLOGRECORD)) {
            const EVENTLOGRECORD *rec = (const EVENTLOGRECORD *)(g_evbuf + off);
            if (rec->Length < sizeof(EVENTLOGRECORD) || rec->Length > read - off || (rec->Length & 3)) break;
            if (rec->RecordNumber >= ch->next_record) {
                ch->next_record = rec->RecordNumber + 1;
                handle_event(ch, rec, alerts, skipped);
            }
            off += rec->Length;
        }
    }
    CloseEventLog(h);
}

static void scan_windows_events(void) {
    unsigned alerts = 0, skipped = 0;
    g_failed_logons_scan = 0;
    for (size_t i = 0; i < ARRAY_LEN(g_channels); ++i)
        scan_event_channel(&g_channels[i], &alerts, &skipped);

    if (skipped)
        raise_alert(NULL, 0, SEV_INFO,
                    "%u evenements pertinents supplementaires non detailles (limite par scan atteinte).", skipped);
    if (g_failed_logons_scan >= FAILED_LOGON_THRESHOLD)
        raise_alert("BRUTE_FORCE", COOLDOWN_BRUTE, SEV_ELEVE,
                    "%u echecs d'ouverture de session (4625) en un scan : tentative de force brute possible.",
                    g_failed_logons_scan);
}

static void scan_resources(void) {
    MEMORYSTATUSEX mem;
    ULARGE_INTEGER free_user, total, total_free;
    char drive[MAX_PATH];
    DWORD n;

    ZeroMemory(&mem, sizeof(mem));
    mem.dwLength = sizeof(mem);
    if (GlobalMemoryStatusEx(&mem) && mem.dwMemoryLoad >= 95)
        raise_alert("MEMORY_HIGH", COOLDOWN_RESOURCE, SEV_FAIBLE,
                    "Utilisation memoire tres elevee : %lu%%", mem.dwMemoryLoad);

    n = GetEnvironmentVariableA("SystemDrive", drive, sizeof(drive) - 1);
    if (!n || n >= sizeof(drive) - 1) str_copy(drive, sizeof(drive), "C:");
    strncat(drive, "\\", sizeof(drive) - strlen(drive) - 1);
    if (GetDiskFreeSpaceExA(drive, &free_user, &total, &total_free) && total.QuadPart) {
        unsigned used = 100u - (unsigned)((total_free.QuadPart * 100ULL) / total.QuadPart);
        if (used >= 98)
            raise_alert("DISK_HIGH", COOLDOWN_RESOURCE, SEV_FAIBLE,
                        "Espace disque %s critique : %u%% utilise", drive, used);
    }
}

static void check_defender(void) {
    SC_HANDLE manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager) return;
    SC_HANDLE service = OpenServiceA(manager, "WinDefend", SERVICE_QUERY_STATUS);
    if (service) {
        SERVICE_STATUS_PROCESS status;
        DWORD needed = 0;
        if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (LPBYTE)&status, sizeof(status), &needed) &&
            status.dwCurrentState != SERVICE_RUNNING)
            raise_alert("DEFENDER_STOPPED", COOLDOWN_DEFENDER, SEV_MOYEN,
                        "Le service Windows Defender n'est pas en cours d'execution "
                        "(normal si un autre antivirus est installe). Verifier Securite Windows.");
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
}

static int is_elevated(void) {
    HANDLE tok;
    TOKEN_ELEVATION e;
    DWORD n;
    int r = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        if (GetTokenInformation(tok, TokenElevation, &e, sizeof(e), &n)) r = e.TokenIsElevated != 0;
        CloseHandle(tok);
    }
    return r;
}

static void draw_line(void) {
    puts("+------------------------------------------------------------------------------+");
}

static void render_dashboard(void) {
    char ts[40];
    int width = console_width();
    int msg_width = width - 32;
    const EventChannel *sec = &g_channels[ARRAY_LEN(g_channels) - 1];
    if (msg_width < 20) msg_width = 20;
    timestamp(ts, sizeof(ts));

    clear_screen();
    set_color(FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    draw_line();
    puts("|                     KORNEEV IDS  |  WINDOWS SECURITY MONITOR                  |");
    puts("|                Surveillance locale - detection non destructive               |");
    draw_line();
    reset_color();

    printf("  Etat            : %s\n", g_status);
    printf("  Droits          : %s\n", g_stats.elevated ? "Administrateur"
           : "Standard (journal Security et certains chemins inaccessibles)");
    printf("  Dernier scan    : %s  (#%llu, %lu ms)\n", ts, g_stats.scans, g_stats.last_scan_ms);
    printf("  Processus       : %u  (nouveaux : %u, indicateurs : %u)\n",
           g_stats.processes, g_stats.new_processes, g_stats.suspicious_processes);
    printf("  Connexions TCP  : %u  (etablies : %u, ecoute : %u, ports surveilles : %u)%s\n",
           g_stats.connections, g_stats.established, g_stats.listening, g_stats.watched_connections,
           p_GetExtendedTcpTable ? "" : "  [iphlpapi indisponible]");
    printf("  Evenements      : %llu pertinents dont %llu Security%s\n",
           g_stats.windows_events, g_stats.security_events,
           sec->available ? "" : "  [journal Security inaccessible]");
    printf("  Alertes totales : %llu\n", g_stats.alerts_total);
    printf("  Journal         : %s\n", g_log_status);
    draw_line();

    puts("  DERNIERES ALERTES");
    if (g_recent_count == 0) puts("  (aucune)");
    for (size_t i = 0; i < g_recent_count; ++i) {
        size_t idx = (g_recent_head + RECENT_ALERTS - 1 - i) % RECENT_ALERTS;
        const RecentAlert *r = &g_recent[idx];
        printf("  %s ", strlen(r->ts) > 11 ? r->ts + 11 : r->ts);
        set_color(k_sev_color[r->sev]);
        printf("[%-8s]", k_sev_name[r->sev]);
        reset_color();
        printf(" %.*s\n", msg_width, r->msg);
    }
    draw_line();
    puts("  [R/1] Scan immediat   [E] Observateur d'evenements   [L] Journal   [Q] Quitter");
    puts("  Note : les detections par nom/port sont des indicateurs, pas une preuve.");

    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(g_out, &csbi)) g_countdown_pos = csbi.dwCursorPosition;
    fflush(stdout);
}

static void draw_countdown(unsigned seconds) {
    SetConsoleCursorPosition(g_out, g_countdown_pos);
    printf("  Prochain scan automatique dans %2u s   ", seconds);
    fflush(stdout);
}

static void open_system_tool(const char *file, const char *args) {
    char path[MAX_PATH * 2];
    if (!g_sysdir[0]) return;
    snprintf(path, sizeof(path), "%s\\%s", g_sysdir, file);
    ShellExecuteA(NULL, "open", path, args, g_sysdir, SW_SHOWNORMAL);
}

static void open_log(void) {
    if (!g_log_file[0]) return;
    open_system_tool("notepad.exe", g_log_file);
}

static int wait_next_scan(void) {
    ULONGLONG start = GetTickCount64();
    unsigned last_shown = 0xFFFFFFFFu;
    while (g_running) {
        ULONGLONG elapsed = GetTickCount64() - start;
        if (elapsed >= SCAN_INTERVAL_MS) return 1;
        unsigned remaining = (unsigned)((SCAN_INTERVAL_MS - elapsed + 999) / 1000);
        if (remaining != last_shown) {
            draw_countdown(remaining);
            last_shown = remaining;
        }
        while (_kbhit()) {
            int c = _getch();
            if (c == 0 || c == 0xE0) { _getch(); continue; }
            switch (toupper(c)) {
                case 'Q': InterlockedExchange(&g_running, 0); return 0;
                case 'R': case '1': return 1;
                case 'L': open_log(); break;
                case 'E': open_system_tool("eventvwr.msc", NULL); break;
                default: break;
            }
        }
        Sleep(50);
    }
    return 0;
}

static BOOL WINAPI on_console_ctrl(DWORD type) {
    (void)type;
    InterlockedExchange(&g_running, 0);
    return TRUE;
}

static void run_scan(void) {
    ULONGLONG t0 = GetTickCount64();
    ++g_stats.scans;
    set_status("SURVEILLANCE ACTIVE");
    scan_processes();
    scan_connections();
    scan_resources();
    check_defender();
    scan_windows_events();
    g_stats.last_scan_ms = (DWORD)(GetTickCount64() - t0);
}

int main(void) {
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    WSADATA wsa;
    UINT n;

    harden_dll_loading();

    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (GetConsoleScreenBufferInfo(g_out, &csbi)) g_default_attr = csbi.wAttributes;
    SetConsoleTitleA("KORNEEV IDS | Windows Security Monitor");

    n = GetWindowsDirectoryA(g_windir, MAX_PATH);
    if (!n || n >= MAX_PATH) g_windir[0] = '\0';
    n = GetSystemDirectoryA(g_sysdir, MAX_PATH);
    if (!n || n >= MAX_PATH) g_sysdir[0] = '\0';
    load_iphlpapi();

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        puts("Erreur : initialisation Winsock impossible.");
        return 1;
    }

    g_evbuf_size = EVENT_BUFFER_INITIAL;
    g_evbuf = (BYTE *)malloc(g_evbuf_size);
    if (!g_evbuf) {
        puts("Erreur : memoire insuffisante.");
        WSACleanup();
        return 1;
    }

    SetConsoleCtrlHandler(on_console_ctrl, TRUE);
    g_stats.elevated = is_elevated();
    init_log_path(g_stats.elevated);
    show_cursor(FALSE);

    raise_alert(NULL, 0, SEV_INFO, "Demarrage de Korneev IDS (droits %s)",
                g_stats.elevated ? "administrateur" : "standard");

    while (g_running) {
        run_scan();
        render_dashboard();
        if (!wait_next_scan()) break;
    }

    raise_alert(NULL, 0, SEV_INFO, "Arret de Korneev IDS");
    show_cursor(TRUE);
    reset_color();
    puts("\n  Korneev IDS arrete.");

    free(g_evbuf);
    free(g_procs_a.items);
    free(g_procs_b.items);
    WSACleanup();
    return 0;
}
