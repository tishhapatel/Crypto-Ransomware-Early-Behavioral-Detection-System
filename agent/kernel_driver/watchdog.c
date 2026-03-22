/*
 * Enterprise Hardening: Kernel Driver Stability & Fail-safe Watchdog
 * Ensures the telemetry driver does not cause BSODs and auto-disables on instability.
 */

#include <ntddk.h>
#include <wdf.h>

#define MAX_MEMORY_POOL_USAGE (1024 * 1024 * 50) // 50MB Max Non-Paged Pool
#define MAX_IRQL_LEVEL DISPATCH_LEVEL

typedef struct _WATCHDOG_STATE {
    LONG TrackingActive;
    ULONG MemoryAllocated;
    LARGE_INTEGER LastHeartbeat;
} WATCHDOG_STATE, *PWATCHDOG_STATE;

WATCHDOG_STATE g_WatchdogState;

// Periodic timer to check health
VOID WatchdogTimerRoutine(_In_ WDFTIMER Timer) {
    UNREFERENCED_PARAMETER(Timer);
    
    // Bounds Checking: BSOD Prevention
    if (g_WatchdogState.MemoryAllocated > MAX_MEMORY_POOL_USAGE) {
        KdPrint(("Watchdog: Memory threshold exceeded. Auto-disabling telemetry gathering to prevent BSOD.\n"));
        InterlockedExchange(&g_WatchdogState.TrackingActive, 0);
        return;
    }

    // IRQL Validation
    KIRQL currentIrql = KeGetCurrentIrql();
    if (currentIrql > MAX_IRQL_LEVEL) {
        KdPrint(("Watchdog: Critical IRQL violation detected. Failsafe activated.\n"));
        InterlockedExchange(&g_WatchdogState.TrackingActive, 0);
        return;
    }

    // Check UI/User-Mode Agent Heartbeat
    LARGE_INTEGER currentTime;
    KeQuerySystemTime(&currentTime);
    
    // If agent hasn't responded in 60s, disable driver interception to prevent blocking system IO
    if ((currentTime.QuadPart - g_WatchdogState.LastHeartbeat.QuadPart) > (60 * 10000000LL)) {
        KdPrint(("Watchdog: User-mode agent dead. Stopping interception.\n"));
        InterlockedExchange(&g_WatchdogState.TrackingActive, 0);
    }
}

NTSTATUS WatchdogInitialize() {
    g_WatchdogState.TrackingActive = 1;
    g_WatchdogState.MemoryAllocated = 0;
    KeQuerySystemTime(&g_WatchdogState.LastHeartbeat);
    KdPrint(("Watchdog initialized successfully.\n"));
    return STATUS_SUCCESS;
}
