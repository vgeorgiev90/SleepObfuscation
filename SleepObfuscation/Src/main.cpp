#include <main.h>





int main() {

	NTAPIS NtAPIs = { 0 };
	LPCSTR sleepTechnique = "Ekko";
	UINT32 dwDelay = 5 * 1000;  // 5 secs


	if (!InitializeAPIs(&NtAPIs)) {
		printf("[!] Failed initializing required APIs\n");
		return -1;
	}


	if ((strcmp(sleepTechnique, "Ekko")) == 0) {
		while (TRUE) {
			EkkoSleep(&NtAPIs, dwDelay);
		}
	}
	else if ((strcmp(sleepTechnique, "Foliage")) == 0) {
		while (TRUE) {
			FoliageSleep(&NtAPIs, dwDelay);
		}
	} 
	else if ((strcmp(sleepTechnique, "Zilean")) == 0) {
		while (TRUE) {
			ZilieanSleep(&NtAPIs, dwDelay);
		}
	}
	else if ((strcmp(sleepTechnique, "EkkoSpoof")) == 0) {
		while (TRUE) {
			EkkoSleepWithStackSpoof(&NtAPIs, dwDelay);
		}
	}
	else {
		printf("[!] Invalid choice\n");
	}
}