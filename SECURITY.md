# Security Policy & Responsible Use

## Authorized & Ethical Use Only

**System Core** (`com.android.systemcore`) is developed and maintained by **Hariharan** strictly for **authorized security testing, educational research, and defensive mobile application analysis**.

You may use this software **only** under the following conditions:
- **Owned Devices & Environments**: On test devices and emulators that you own and control.
- **Explicit Authorization**: Against mobile applications or APIs for which you have explicit, written authorization from the application owner (e.g., authorized penetration tests, bug bounty programs within scope, internal QA/security audits).
- **Good-Faith Research**: To evaluate, verify, and strengthen SSL pinning, root detection, and RASP controls in your own or authorized software.

## Prohibited Use

You must **not** use System Core for:
- Unauthorized access to or tampering with third-party applications, accounts, or backend services.
- Bypassing security controls on systems where you lack explicit permission.
- Fraud, financial abuse, credential theft, or redistribution as malware.

## Reporting a Vulnerability

If you discover a security vulnerability in System Core itself (for example, in `ConfigProvider`, IPC handling, or APK parsing):
1. **Do not** open a public issue with exploit details.
2. Report it privately to the maintainer (**Hariharan**) via GitHub Private Vulnerability Reporting or direct maintainer contact on the repository.
3. Include steps to reproduce and the affected component so it can be patched promptly.

## Disclaimer

This software is provided **"AS IS"**, without warranty of any kind, under the [MIT License](LICENSE). Users are solely responsible for ensuring their testing complies with all applicable laws, organizational policies, and scope agreements. The author assumes no liability for misuse or unauthorized activity.
