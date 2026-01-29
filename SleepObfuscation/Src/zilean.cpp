#include <main.h>




VOID ZilieanSleep(PNTAPIS pNtAPIs, DWORD delay) {

	BYTE rnd[16] = { 0 };
	USTRING key = { 0 };
	USTRING programImage = { 0 };
	NTSTATUS status = 0x00;
	HANDLE hWait = NULL;
	HANDLE hEvent = NULL;
	HANDLE hEventStart = NULL;
	HANDLE hEventEnd = NULL;
	HANDLE hEventWait = NULL;
	CONTEXT contexts[7] = { 0 };
	CONTEXT initCtx = { 0 };
	DWORD oldProtect = 0;
	DWORD timerDelay = 0;


	printf("[+] Starting Ziliean sleep\n");

	// Get the image base and size
	PVOID imageBase = GetModuleHandleA(NULL);
	ULONG imageSize = ((PIMAGE_NT_HEADERS)((PBYTE)imageBase + ((PIMAGE_DOS_HEADER)imageBase)->e_lfanew))->OptionalHeader.SizeOfImage;
	printf("[+] Program base: 0x%p, size: %ld\n", imageBase, imageSize);

	// Generate the key
	for (int i = 0; i < 16; i++) {
		rnd[i] = (BYTE)Random32();
	}

	key.Buffer = rnd;
	key.Length = key.MaximumLength = sizeof(rnd);

	programImage.Buffer = (PUCHAR)imageBase;
	programImage.Length = programImage.MaximumLength = imageSize;

	// Create events for starting the chain and the chain end
	if (!NT_SUCCESS(status = pNtAPIs->fnCreateEvent(&hEvent, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE))) {
		printf("[!] NtCreateEvent failed: 0x%08X\n", status);
		goto _CLEANUP;
	}
	if (!NT_SUCCESS(status = pNtAPIs->fnCreateEvent(&hEventStart, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE))) {
		printf("[!] NtCreateEvent failed: 0x%08X\n", status);
		goto _CLEANUP;
	}
	if (!NT_SUCCESS(status = pNtAPIs->fnCreateEvent(&hEventEnd, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE))) {
		printf("[!] NtCreateEvent failed: 0x%08X\n", status);
		goto _CLEANUP;
	}
	if (!NT_SUCCESS(status = pNtAPIs->fnCreateEvent(&hEventWait, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE))) {
		printf("[!] NtCreateEvent failed: 0x%08X\n", status);
		goto _CLEANUP;
	}


	// avoid race conditions
	if (NT_SUCCESS(status = pNtAPIs->fnRegisterWait(&hWait, hEventWait, (WAITORTIMERCALLBACKFUNC)RtlCaptureContext, &initCtx, delay += 100, WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD))) {

		// wait until rtlcapturecontext is finished
		if (NT_SUCCESS(status = pNtAPIs->fnRegisterWait(&hWait, hEventWait, (WAITORTIMERCALLBACKFUNC)SetEvent, hEvent, delay += 100, WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD))) {

			// wait until the context is retrieved
			if (NT_SUCCESS(status = pNtAPIs->fnWaitForSingleObject(hEvent, FALSE, FALSE))) {

				// Copy the base context
				for (int i = 0; i < 7; i++) {
					memcpy(&contexts[i], &initCtx, sizeof(CONTEXT));
					contexts[i].Rsp -= sizeof(PVOID);
				}

				// Prepare the ROP chain
				// Wait for the start event to start the ROP chain
				contexts[0].Rip = (ULONG_PTR)pNtAPIs->fnWaitForSingleObject;
				contexts[0].Rcx = (ULONG_PTR)hEventStart;
				contexts[0].Rdx = (ULONG_PTR)FALSE;
				contexts[0].R8 = (ULONG_PTR)NULL;

				// Change the memory protections of the image to RW
				contexts[1].Rip = (ULONG_PTR)VirtualProtect;
				contexts[1].Rcx = (ULONG_PTR)imageBase;
				contexts[1].Rdx = (ULONG_PTR)imageSize;
				contexts[1].R8 = (ULONG_PTR)PAGE_READWRITE;
				contexts[1].R9 = (ULONG_PTR)&oldProtect;


				// Call to SystemFunction02 for encryption
				contexts[2].Rip = (ULONG_PTR)pNtAPIs->fnEncrypt;
				contexts[2].Rcx = (ULONG_PTR)&programImage;
				contexts[2].Rdx = (ULONG_PTR)&key;

				// waitforsingle object to simulate sleep
				contexts[3].Rip = (ULONG_PTR)WaitForSingleObjectEx; //(ULONG_PTR)pNtAPIs->fnWaitForSingleObject;
				contexts[3].Rcx = (ULONG_PTR)GetCurrentProcess();
				contexts[3].Rdx = (ULONG_PTR)delay;
				contexts[3].R8 = (ULONG_PTR)FALSE;

				// Call to SystemFunction02 for decryption
				contexts[4].Rip = (ULONG_PTR)pNtAPIs->fnEncrypt;
				contexts[4].Rcx = (ULONG_PTR)&programImage;
				contexts[4].Rdx = (ULONG_PTR)&key;

				// Change the memory protection to RX
				contexts[5].Rip = (ULONG_PTR)VirtualProtect;
				contexts[5].Rcx = (ULONG_PTR)imageBase;
				contexts[5].Rdx = (ULONG_PTR)imageSize;
				contexts[5].R8 = (ULONG_PTR)PAGE_EXECUTE_READ;
				contexts[5].R9 = (ULONG_PTR)&oldProtect;

				// Set the end event
				contexts[6].Rip = (ULONG_PTR)SetEvent;
				contexts[6].Rcx = (ULONG_PTR)hEventEnd;

				printf("[+] Queueing obfuscation chain\n");

				// execute timers
				for (int i = 0; i < 7; i++) {
					if (!NT_SUCCESS(status = pNtAPIs->fnRegisterWait(&hWait, hEventWait,
						(WAITORTIMERCALLBACKFUNC)pNtAPIs->fnNtContinue, &contexts[i], timerDelay += 100, WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD)))
					{
						printf("[!] RtlRegisterWait failed: 0x%08X\n", status);
						goto _CLEANUP;
					}
				}

				printf("[+] Triggering the sleep obfuscation\n\n");
				if (!NT_SUCCESS(status = pNtAPIs->fnSignalAndWaitForSingleObject(hEventStart, hEventEnd, FALSE, NULL))) {
					printf("[!] NtSignalAndWaitForSingleObject failed: 0x%08X\n", status);
					goto _CLEANUP;
				}

			}
			else {
				printf("[!] Failed waiting for RtlCaptureContext: 0x%08X\n", status);
				goto _CLEANUP;
			}
		}
		else {
			printf("[!] RtlRegisterWait [SetEvent] failed: 0x%08X\n", status);
			goto _CLEANUP;
		}
	}
	else {
		printf("[!] RtlRegisterWait [RtlCaptureContext] failed: 0x%08X\n", status);
		goto _CLEANUP;
	}


_CLEANUP:
	if (hEventWait) {
		CloseHandle(hEventWait);
		hEventWait = NULL;
	}
	if (hEvent) {
		CloseHandle(hEvent);
		hEvent = NULL;
	}
	if (hEventStart) {
		CloseHandle(hEventStart);
		hEventStart = NULL;
	}
	if (hEventEnd) {
		CloseHandle(hEventEnd);
		hEventEnd = NULL;
	}
}