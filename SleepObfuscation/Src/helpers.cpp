#include <main.h>



ULONG Random32() {
	UINT32 Seed = 0;

	_rdrand32_step(&Seed);

	return Seed;
}



BOOL InitializeAPIs(PNTAPIS pNtAPIs) {

	printf("[+] Initializing required APIs\n");

	HMODULE hModule = GetModuleHandleA("ntdll.dll");
	if (hModule == NULL) {
		printf("[+] Failed getting module handle\n");
		return FALSE;
	}

	HMODULE hModule2 = LoadLibraryA("advapi32.dll");
	if (hModule2 == NULL) {
		printf("[+] Failed loading module\n");
		return FALSE;
	}


	pNtAPIs->fnCreateEvent = (NtCreateEvent_t)GetProcAddress(hModule, "NtCreateEvent");
	pNtAPIs->fnCreateTimer = (RtlCreateTimer_t)GetProcAddress(hModule, "RtlCreateTimer");
	pNtAPIs->fnCreateTimerQueue = (RtlCreateTimerQueue_t)GetProcAddress(hModule, "RtlCreateTimerQueue");
	pNtAPIs->fnDeleteTimerQueue = (RtlDeleteTimerQueue_t)GetProcAddress(hModule, "RtlDeleteTimerQueue");
	pNtAPIs->fnEncrypt = GetProcAddress(hModule2, "SystemFunction032");
	pNtAPIs->fnNtContinue = GetProcAddress(hModule, "NtContinue");
	pNtAPIs->fnRegisterWait = (RtlRegisterWait_t)GetProcAddress(hModule, "RtlRegisterWait");
	pNtAPIs->fnSignalAndWaitForSingleObject = (NtSignalAndWaitForSingleObject_t)GetProcAddress(hModule, "NtSignalAndWaitForSingleObject");
	pNtAPIs->fnWaitForSingleObject = (NtWaitForSingleObject_t)GetProcAddress(hModule, "NtWaitForSingleObject");

	// foliage
	pNtAPIs->fnCreateThreadEx = (NtCreateThreadEx_t)GetProcAddress(hModule, "NtCreateThreadEx");
	pNtAPIs->fnGetContextThread = (NtGetContextThread_t)GetProcAddress(hModule, "NtGetContextThread");
	pNtAPIs->fnQueueApcThread = (NtQueueApcThread_t)GetProcAddress(hModule, "NtQueueApcThread");
	pNtAPIs->fnAlertResumeThread = (NtAlertResumeThread_t)GetProcAddress(hModule, "NtAlertResumeThread");
	pNtAPIs->fnNtTestAlert = (NtTestAlert)GetProcAddress(hModule, "NtTestAlert");

	return TRUE;
}