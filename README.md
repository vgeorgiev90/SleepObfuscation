# Windows x64 Sleep Obfuscation Techniques



This repository demonstrates and compares multiple sleep obfuscation techniques on Windows x64, focusing on how in-memory payloads can evade user-mode inspection during dormant execution periods.

---

### 📌 Overview

Sleep obfuscation is a class of evasion technique used by malware to conceal its memory footprint — especially when it’s idle or waiting for commands — from in-memory scanners and EDR solutions. Instead of simply calling `Sleep()` or a similar delay API, sleep obfuscation:

- Encrypts or otherwise obfuscates the malicious code in memory.

- Alters memory permissions (e.g., from executable to non-executable).

- Inserts a controlled delay using timer objects or ROP chains.

- Decrypts/restores the code only when needed.

This project implements and compares three well-known sleep obfuscation techniques within a single, modular Windows x64 codebase:

- Ekko

- Zilean

- Foliage

Each technique is implemented as a standalone module but shares a common execution framework for clarity and comparison.

---

⚠️ Disclaimer

This project is provided strictly for educational and research purposes.
It is intended to demonstrate Windows internals, defensive evasion concepts, and memory management behavior relevant to red team tooling and malware analysis.

Do not deploy this code in environments you do not own or have explicit permission to test.

---

### 🧠 Techniques Implemented
### 1️⃣ Ekko Sleep Obfuscation

#### Concept:

At its core, Ekko is an execution/obfuscation pattern that:

- Uses Windows Timer Queues to schedule deferred execution of functions.

- Queues callbacks that use NtContinue with crafted thread context structures to run arbitrary actions (encryption, sleep, decryption, permissions changes).

- Works by chaining these timer callbacks so that the program periodically obfuscates and deobfuscates itself during “sleep” cycles.

#### Key characteristics:

- Uses CreateTimerQueueTimer

- Transitions memory pages to `PAGE_READWRITE`

- Encrypts/decrypts payload in place (most of the times trough RC4)

- Execution is resumed via a callback rather than a direct `Sleep()` return

#### Why it works

Most memory scanners and EDRs work by looking for:
- Suspicious executable memory with unknown content.

- Patterns or byte signatures in memory.

- PE structures that match malicious traits.

By encrypting payloads and toggling executable permissions during idle periods, Ekko greatly reduces exposed artifacts that such tools rely on. It effectively hides code until absolutely necessary.

---

### 2️⃣ Zilean Sleep Obfuscation

#### Concept:

Zilean is a variant of Ekko sleep obfuscation — an advanced malware evasion technique used to hide malicious code in memory during idle periods so defensive tools (memory scanners, EDRs) are less likely to detect it. Like Ekko, Zilean leverages native Windows APIs and low-level execution tricks to:

- Encrypt its in-memory code or data during idle periods, and

- Hide execution artifacts by altering execution flow in stealthy ways.

However, instead of using `CreateTimerQueueTimer` like Ekko, Zilean uses `RtlRegisterWait` with carefully crafted callbacks that invoke `NtContinue` with a prepared CONTEXT structure to execute different stages of the obfuscation cycle.

---

### 3️⃣ Foliage Sleep Obfuscation

#### Concept:

Foliage is one of the earliest modern sleep obfuscation techniques designed to evade in-memory detection by EDRs and scanners. It predates Ekko and Zilean and introduced the core idea that later techniques refined. 

Unlike Ekko and Zilean, Foliage does not rely on timer queues or RegisterWait callbacks. Instead, it uses Asynchronous Procedure Calls (APCs) that are scheduled on a separate worker thread. The goal of the technique is again the same, to encrypt the payload during sleep cycles and restore it afterwards.

---

### 🧩 Project Structure

```bash
├── Src/
│   ├── ekko.cpp
│   ├── zilean.cpp
│   ├── foliage.cpp
│   └── main.cpp
│
├── Include/
│   ├── structs.h
│   └── main.h
│
├── README.md
└── build/
```

Each technique:

- Is implemented independently

- Exposes a consistent interface

---

### 🚀 Example Usage

A simple main function is inclued so every technique can be demonstrated

```C++
	LPCSTR sleepTechnique = "Ekko";
	UINT32 dwDelay = 5 * 1000;  // 5 secs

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
```

#### This design allows:

- Easy comparison of techniques

- Clean extension for additional methods

- Controlled experimentation during analysis

#### 🛠️ Build Notes

Platform: Windows 10 / 11 x64

Compiler: MSVC (Visual Studio)

Architecture: x64 only

Dependencies: Win32 API only (no external libraries)

This project intentionally avoids third-party dependencies to keep the focus on native Windows internals.

#### 🎯 Learning Objectives

This project was created to deepen understanding of:

- Windows memory management

- Threading, fibers, and APCs

- Timer queues and callback-based execution

- Defensive evasion trade-offs

- Detection surface reduction during dormant execution

---

### 📚 Credits & References

- [MalDev Academy](https://maldevacademy.com/)'s malware development course that explains the techniques in great detail.
