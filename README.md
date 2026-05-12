<p align="center">
  <img src="https://i.imgur.com/zpzdHVV.jpg" width="500"/>
</p>

<h1 align="center">Arsenal</h1>
<p align="center">Silent Crypto Miner</p>


[![C++](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](https://en.cppreference.com/w/cpp/17)
[![Windows](https://img.shields.io/badge/Platform-Windows-0078D4.svg)](https://www.microsoft.com/windows)
[![Status](https://img.shields.io/badge/Status-In%20Development-yellow.svg)](#project-status)
[![License](https://img.shields.io/badge/License-Unlicensed-red.svg)](#license)

A silent Windows cryptominer deployer with advanced stealth capabilities, inspired by legacy projects like Unam. Arsenal comes with a custom builder and bundles a modified xmrig miner, a watchdog service, and the r77 rootkit into a single installer that executes with minimal disk footprint and maximum evasion.

---

## ⚠️ Disclaimer

**This software is provided for educational and research purposes only.** The author is not responsible for any misuse or damage caused by this project. Use it only on systems you own or have explicit permission to test. Unauthorized access to computer systems is illegal.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Architecture](#architecture)
- [Project Status](#project-status)
- [Contributing](#contributing)
- [License](#license)
- [Disclaimer](#disclaimer)

---

## Overview

Arsenal is an educational cryptominer deployment framework designed to demonstrate advanced Windows evasion techniques. It combines multiple sophisticated components to achieve stealthy execution:

- **Encrypted Resource Bundling**: All payloads are encrypted and stored as resources within the installer
- **Process Hollowing**: The miner executes within legitimate system processes, avoiding detection
- **Fileless ring 3 rootkit-Level Hiding**: Integration with the r77 rootkit to hide processes and registry keys from user-mode inspection
- **EDR Evasion**: Implements SysWhispers4 indirect syscalls to bypass endpoint detection and response solutions
- **Automatic Recovery**: A watchdog service monitors and restores the miner if terminated
- **Persistence Mechanisms**: Multiple fallback methods including scheduled tasks and registry entries

This project represents an early-stage exploration of C++ and malware development concepts. It is intended for security researchers, students, and professionals studying defensive security measures.

## Custom xmrig Build

The miner binary (`xmrig.exe`) included in this project is **not** an off‑the‑shelf xmrig release. It has been heavily modified for stealthy injection and silent operation.

### What was changed

- **Idle‑based CPU throttling** – When the user is actively using the computer, the miner limits itself to approximately **30% of CPU resources**. After **5 minutes of inactivity**, it smoothly ramps up to **70%** to balance hashrate and system responsiveness.
- **Embedded configuration loading** – The miner reads its settings directly from an in‑memory buffer provided by the installer.
- **Injection‑ready compilation** – The binary was compiled with specific linker settings and stripped imports to be compatible with process hollowing into legitimate system processes (e.g., `explorer.exe`).

---

## Features

- ✅ **Stealthy Deployment** – All payloads stored encrypted as resources
- ✅ **Process Hollowing** – Miner runs inside explorer.exe / notepad.exe
- ✅ **Watchdog Automatic Recovery** – Restores deleted miner and configuration
- ✅ **r77 Rootkit Integration** – Hides processes and registry keys from Task Manager
- ✅ **SysWhispers4 Indirect Syscalls** – EDR evasion through syscall obfuscation
- ✅ **Self-Copy to Hidden Directory** – Masqueraded working directory with minimal disk footprint
- ✅ **Persistence via Registry** – Registry persistance
- ✅ **Windows Defender Exclusion** – Automated PowerShell-based exclusion setup
- ✅ **In-Memory Execution** – Minimal disk artifacts and forensic traces

---

## Requirements

### System Requirements

- **Operating System**: Windows 10 / Windows 11 (x64)
- **Privileges**: Administrator access required for installation
- **Architecture**: x64 only

### Development Requirements

- **Visual Studio 2019, 2022, or 2026** with the "Desktop development with C++" workload
- **x64 Native Tools Command Prompt for VS** (installed with Visual Studio)
- **C++17 or later** support

### Installation Steps

1. **Install Visual Studio Build Tools**
   - Download from [https://aka.ms/vs/stable/vs_BuildTools.exe](https://aka.ms/vs/stable/vs_BuildTools.exe)
   - After installation, select the "Desktop development with C++" workload
   - Ensure x64 tools are included

2. **Verify Installation**
   ```bash
   # Open x64 Native Tools Command Prompt for VS and verify cl.exe is available
   cl.exe
   ```

---

## Installation

### Building from Source

1. **Clone the Repository**
   ```bash
   git clone https://github.com/notarsenaldev/Arsenal.git
   cd Arsenal
   ```

2. **Configure Mining Pool Settings**
   
   Edit `resources/config.json` with your mining pool details:
   
   ```json
   {
       "pause-on-active": true, // DO NOT CHANGE!
       "autosave": false, // DO NOT CHANGE!
       "cpu": { "enabled": true },
       "pools": [
           {
               "url": "POOL:PORT",
               "tls": true,
               "coin": null,
               "user": "WALLET_ADDRESS",
               "keepalive": true
           }
       ]
   }
   ```

   **Configuration Parameters**:
   - `pools`: Array of mining pool configurations
   - `url`: Mining pool address and port
   - `tls`: Enable TLS encryption for pool communication
   - `user`: Your wallet address or mining username

3. **Build the Installer**
   
   Open the **x64 Native Tools Command Prompt for VS** and execute:
   
   ```bash
   cd C:\path\to\Arsenal
   build.bat
   ```

4. **Locate the Installer**
   
   The compiled installer will be created at:
   ```
   bin\Installer.exe
   ```

---

## Do I need to patch the installer?

**If you compiled from source** and already modified `resources/config.json` with your own pool and wallet **before** running `build.bat`, your `Installer.exe` is fully ready. You can skip the patcher and go straight to deployment – the build process will have embedded your custom configuration.

**If you downloaded a pre‑compiled `Installer.exe` from the Releases page**, it contains generic placeholder strings (`POOL:PORT`, `WALLET_ADRESS`). To personalize it quickly, use the **Config Patcher** below.

## Config Patcher

Once `Installer.exe` is compiled, it still contains a **placeholder configuration** (the `POOL:PORT` and `WALLET_ADRESS` strings). To personalize it with your own pool and wallet information without rebuilding, use the **Arsenal Builder.exe** located in the `build` folder.

### How It Works

The patcher is a small tool that directly overwrites specific parts of the `Installer.exe` binary:

1. It searches for the **known placeholder strings** inside the executable’s resource or data section.
2. It replaces them with the values you provided inside the builder (pool URL, wallet, TLS setting).
3. It preserves the exact size of the replacement fields, so the binary structure remains intact and the digital signature (if any) is irrelevant.

This means you can compile the installer **only once** or you can download it from Release and then patch it multiple times with different configurations – no need to re‑encrypt payloads or rebuild resources.

### How to Patch the Installer

1. **Check the builder exists**  
   Make sure the file `builder/Arsenal Builder.exe` is present – it was created during the main compilation.

2. **Open the Arsenal Builder**  
   Launch `Arsenal Builder.exe` from the `builder` folder.

3. **Select the installer**  
   The builder automatically looks for `Installer.exe` in the `../bin` directory (relative to its own location).  
   - If found, it will display **`Installer: Installer.exe`** in green.  
   - If **not found**, a red **`Not Found`** warning appears – you can then click **Browse** and manually select your `Installer.exe`.

4. **Fill in your settings**  
   Enter the required fields:  
   - **Pool:Port** – the URL / IP and port of your mining pool (e.g., `pool.example.com:3333`).  
   - **Wallet address** – your own wallet (e.g., `4A…`).  
   *If you use an **xmrig proxy**, you can fill the pool field with `proxy_ip:port` and leave the wallet field **empty** – the proxy will supply the wallet.*

5. **Patch**  
   Click the **Patch** button. The tool overwrites the placeholder strings directly inside the executable.  
   You should see a **Success** message, indicating the installer is ready for deployment.

## Usage

### Deployment

1. **Run as Administrator**
   
   Execute the installer with administrator privileges:
   ```bash
   Installer.exe
   ```

2. **Installation Process**
   
   The installer will:
   - Extract encrypted payloads from resources
   - Create a hidden system directory for operation
   - Load and execute the r77 rootkit into memory
   - Launch the watchdog service
   - Configure persistence mechanisms
   - Add Windows Defender exclusions

3. **Verification**
   
   After installation, the miner will be running inside a hollowed process and will not appear in Task Manager.


## Architecture

### Component Overview

```
┌─────────────────────────────────────────────────────────┐
│                    Installer.exe                        │
│  (Encrypted Resources: Miner, Watchdog, r77 Rootkit)    │
└────────────────────┬────────────────────────────────────┘
                     │
                     ▼
        ┌────────────────────────────┐
        │   r77 Rootkit              │
        │  (Process/Registry Hiding) │
        └────────────────┬───────────┘
                         │
        ┌────────────────▼───────────┐
        │   Watchdog Service         │
        │  (Monitoring & Recovery)   │
        └────────────────┬───────────┘
                         │
        ┌────────────────▼───────────┐
        │   Process Hollowing        │
        │  (explorer.exe/notepad)    │
        └────────────────┬───────────┘
                         │
        ┌────────────────▼───────────┐
        │   xmrig Miner (Modified)   │
        │  (Cryptocurrency Mining)   │
        └────────────────────────────┘
```

### Key Components

| Component | Purpose | Location |
|-----------|---------|----------|
| **Installer** | Initial deployment and setup | `bin/Installer.exe` |
| **Watchdog** | Monitors and restores miner process | Hidden system directory |
| **Miner** | xmrig-based cryptocurrency miner | Hollowed process memory |
| **r77 Rootkit** | Fileless ring 3 rootkit-level process/registry hiding |
| **Config** | Mining pool and wallet settings | `resources/config.json` |

### Evasion Techniques

- **SysWhispers4**: Indirect syscalls bypass user-mode API hooks
- **Process Hollowing**: Legitimate process image replaced with miner code
- **Rootkit Integration**: Fileless ring 3 rootkit-level hiding from user-mode inspection tools
- **Resource Encryption**: Payloads encrypted until runtime
- **Scheduled Task Persistence**: Survives system restarts

---

## Project Status

**Current Status**: 🟡 **In Development**

### Known Limitations

- Early-stage C++ implementation; code quality improvements needed
- Requires administrator privileges for installation
- Windows 10/11 x64 only
- Antivirus signatures may detect components

---

### Personal Dev Donation

This custom build carries a **fixed 5% developer donation**. This donation is **a small thank you** – attempting to change the xmrig.exe will break the idle‑throttling system and may render the miner unstable.

> **Do not replace `xmrig.exe` with a standard xmrig binary.**  
> A stock xmrig will:  
> * lack the idle‑throttling feature  
> * be unable to load the config
> * fail to inject correctly due to incompatible compilation  
> * simply not function in a hollowed process

The custom binary is tightly integrated with Arsenal’s resource system. Changing it will cause the entire installation to fail.

## Contributing

We welcome contributions from the security research community. Whether you're fixing bugs, improving evasion techniques, or enhancing documentation, your input is valuable.

### How to Contribute

1. **Fork the Repository**
   ```bash
   # Click "Fork" on GitHub
   ```

2. **Create a Feature Branch**
   ```bash
   git clone https://github.com/notarsenaldev/Arsenal.git
   cd Arsenal
   git checkout -b feature/your-feature-name
   ```

3. **Make Your Changes**
   - Follow C++17 coding standards
   - Add comments for complex logic
   - Test thoroughly on isolated systems

4. **Commit Your Changes**
   ```bash
   git add .
   git commit -m "Add: Brief description of changes"
   ```

5. **Push to Your Fork**
   ```bash
   git push origin feature/your-feature-name
   ```

6. **Open a Pull Request**
   - Provide a clear description of changes
   - Reference any related issues
   - Include testing methodology



### Areas for Contribution

- EDR evasion technique improvements
- Process injection method alternatives
- Configuration management enhancements
- Documentation and examples
- Bug fixes and stability improvements
- Performance optimizations

---

## License

This project is provided **without a specific license**. 

**Usage Terms**:
- For educational and research purposes only
- Not for commercial use without explicit permission
- No warranty or liability assumed by the author
- Use at your own risk on systems you own or have permission to test

---

### Educational Value

This project demonstrates:
- Advanced Windows API usage
- Fileless ring 3 rootkit-level rootkit integration
- Process injection and hollowing techniques
- Syscall obfuscation for EDR evasion
- Resource encryption and in-memory execution
- Persistence mechanism implementation

These concepts are valuable for security professionals studying defensive measures and system hardening.

### Support & Questions

For questions or issues:
- Open an issue on GitHub
- https://t.me/+V7fvnEC19jxhNThk

---

## Acknowledgments

- Inspired by legacy projects like Unam
- r77 for fileless ring 3 rootkit-level hiding capabilities
- SysWhispers4 for syscall obfuscation
- xmrig for the mining engine

## Donations

If you want to support this project:

XMR: 87p1Bv7JTsASWHdFFhh98tE414zqkTg77EbZ5UXpxfacAe1bYVyaL3NKs1CF72oStgQSvs96YmRWJ3CnULoStzQ4S89cXnz


*Remember: This tool is for educational purposes only. Unauthorized access to computer systems is illegal. Always obtain proper authorization before testing security tools.*