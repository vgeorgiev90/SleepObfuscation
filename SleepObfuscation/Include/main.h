#pragma once
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <structs.h>
#include <tlhelp32.h>
#include <intrin.h>





#define THREAD_FLAGS_SUSPENDED 0x00000001


typedef enum _EVENT_TYPE {
    NotificationEvent,          // requires manual reset
    SynchronizationEvent        // automatically reset after a signal
} EVENT_TYPE;


typedef NTSTATUS(NTAPI* PUSER_THREAD_START_ROUTINE)(
    PVOID ThreadParam
    );

typedef VOID(NTAPI* PPS_APC_ROUTINE)(
    PVOID ApcArgument1,
    PVOID ApcArgument2,
    PVOID ApcArgument3
    );


typedef NTSTATUS(NTAPI* RtlRegisterWait_t)(
    PHANDLE WaitHandle,
    HANDLE Handle,
    WAITORTIMERCALLBACKFUNC Function,
    PVOID Context,
    ULONG Milliseconds,
    ULONG Flags
    );

typedef NTSTATUS(NTAPI* RtlCreateTimerQueue_t)(
    PHANDLE TimerQueueHandle
    );

typedef NTSTATUS(NTAPI* RtlCreateTimer_t)(
    HANDLE TimerQueueHandle,
    PHANDLE Handle,
    WAITORTIMERCALLBACKFUNC Function,
    PVOID Context,
    ULONG DueTime,
    ULONG Period,
    ULONG Flags
    );

typedef NTSTATUS(NTAPI* RtlDeleteTimerQueue_t)(
    HANDLE TimerQueueHandle
    );

typedef NTSTATUS(NTAPI* NtCreateEvent_t)(
    PHANDLE EventHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    EVENT_TYPE EventType,
    BOOLEAN InitialState
    );

typedef NTSTATUS(NTAPI* NtWaitForSingleObject_t)(
    HANDLE Handle,
    BOOLEAN Alertable,
    PLARGE_INTEGER Timeout
    );

typedef NTSTATUS(NTAPI* NtSignalAndWaitForSingleObject_t)(
    HANDLE SignalHandle,
    HANDLE WaitHandle,
    BOOLEAN Alertable,
    PLARGE_INTEGER Timeout
    );


typedef NTSTATUS(NTAPI* NtCreateThreadEx_t)(
    PHANDLE ThreadHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    HANDLE ProcessHandle,
    PUSER_THREAD_START_ROUTINE StartRoutine,
    PVOID Argument,
    ULONG CreateFlags, // THREAD_CREATE_FLAGS_*
    SIZE_T ZeroBits,
    SIZE_T StackSize,
    SIZE_T MaximumStackSize,
    PPS_ATTRIBUTE_LIST AttributeList
    );

typedef NTSTATUS(NTAPI* NtGetContextThread_t)(
    HANDLE hThread,
    PCONTEXT pCtx
    );


typedef NTSTATUS(NTAPI* NtQueueApcThread_t)(
    HANDLE ThreadHandle,
    PPS_APC_ROUTINE ApcRoutine,
    PVOID ApcArgument1,
    PVOID ApcArgument2,
    PVOID ApcArgument3
    );

typedef NTSTATUS(NTAPI* NtAlertResumeThread_t)(
    HANDLE ThreadHandle,
    PULONG PreviousSuspendCount
    );


typedef PVOID NtTestAlert;
typedef PVOID SystemFunction32;
typedef PVOID NtContinue;


typedef struct _NTAPIS {
    RtlRegisterWait_t fnRegisterWait;
    RtlCreateTimerQueue_t fnCreateTimerQueue;
    RtlCreateTimer_t fnCreateTimer;
    RtlDeleteTimerQueue_t fnDeleteTimerQueue;
    NtCreateEvent_t fnCreateEvent;
    NtWaitForSingleObject_t fnWaitForSingleObject;
    NtSignalAndWaitForSingleObject_t fnSignalAndWaitForSingleObject;
    SystemFunction32 fnEncrypt;
    NtContinue fnNtContinue;

    // foliage
    NtCreateThreadEx_t fnCreateThreadEx;
    NtGetContextThread_t fnGetContextThread;
    NtQueueApcThread_t fnQueueApcThread;
    NtAlertResumeThread_t fnAlertResumeThread;
    NtTestAlert fnNtTestAlert;

} NTAPIS, * PNTAPIS;



ULONG Random32();
BOOL InitializeAPIs(PNTAPIS pNtAPIs);

VOID FoliageSleep(PNTAPIS pNtAPIs, DWORD delay);

VOID EkkoSleep(PNTAPIS pNtAPIs, DWORD delay);
VOID EkkoSleepWithStackSpoof(PNTAPIS pNtAPIs, DWORD delay);

VOID ZilieanSleep(PNTAPIS pNtAPIs, DWORD delay);