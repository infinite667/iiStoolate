# iiStoolate — IIS Hell on Earth

<div align="center">

![Language: Python](https://img.shields.io/badge/Language-Python-3776AB?style=flat-square) ![Target: Windows / IIS](https://img.shields.io/badge/Target-Windows%20%2F%20IIS-0078D6?style=flat-square) ![Project: Vulnerability Research](https://img.shields.io/badge/Project-Vulnerability%20Research-5B6CFF?style=flat-square)

*An IIS and ASP.NET security-research project examining request handling and reported execution behavior.*

**Developed by [Murat Mehmeti — infinite667](https://github.com/infinite667)**

</div>

---

## Table of Contents

- [Overview](#overview)
- [Vulnerability Details](#vulnerability-details)
- [Research Architecture](#research-architecture)
  - [HTTP Request Processing](#http-request-processing)
  - [Windows Component Store](#windows-component-store)
  - [ASP.NET Framework](#aspnet-framework)
  - [Execution Context](#execution-context)
  - [Architectural Overview](#architectural-overview)
- [Features](#features)
- [Affected Environments](#affected-environments)
- [Prerequisites](#prerequisites)
  - [Dependencies](#dependencies)
- [Research Methodology](#research-methodology)
  - [Research Evidence](#research-evidence)
- [Security Impact](#security-impact)
  - [CIA Triad](#cia-triad)
  - [Severity Considerations](#severity-considerations)
- [Attack Surface](#attack-surface)
- [Limitations](#limitations)
- [Detection and Monitoring](#detection-and-monitoring)
  - [Potential Indicators](#potential-indicators)
  - [Recommended Monitoring Sources](#recommended-monitoring-sources)
- [Mitigation](#mitigation)
  - [Defense-in-Depth](#defense-in-depth)
  - [Official Resources](#official-resources)
- [Researcher](#researcher)
  - [Murat Mehmeti](#murat-mehmeti)
  - [Research Interests](#research-interests)
- [Responsible Disclosure](#responsible-disclosure)
- [Disclaimer](#disclaimer)
- [Maintainer](#maintainer)

---

> An IIS and ASP.NET security-research project examining request handling and reported execution behavior.





</div>


## Overview

**iiStoolate**, also known as **IIS Hell on Earth**, is a Python-based security research project investigating potential remote code execution within Microsoft Internet Information Services (IIS) environments utilizing ASP.NET Framework.

The research examines the security implications of legacy Windows HTTP request handling, server-side ASP.NET compilation and the accessibility of Windows component-store resources.

The project focuses on understanding how interactions between multiple trusted Windows technologies may introduce unintended execution behavior within a web server environment.

Its objectives include vulnerability assessment, execution-context analysis, security impact evaluation and defensive detection research.

iiStoolate is implemented using the Python standard library without requiring additional third-party Python packages.

---

## Vulnerability Details

| Property | Description |
|---|---|
| Project | iiStoolate |
| Full Name | IIS Hell on Earth |
| Target Application | Microsoft Internet Information Services |
| Associated Framework | ASP.NET Framework |
| Associated Components | HTTP.sys, WinSxS, ASP.NET |
| Vulnerability Class | Potential Remote Code Execution |
| Attack Vector | Network-based |
| Execution Context | Server-side application process |
| Authentication Requirements | Not independently established |
| User Interaction | Not established across affected environments |
| Programming Language | Python 3 |
| Potential Severity | High to Critical, depending on confirmed conditions |
| Official CVSS Score | Not established |
| Research Type | Independent security research |
| Patch Status | Requires vendor verification |

The research investigates the interaction between HTTP request processing, legacy Windows components and dynamic server-side compilation.

The actual exploitability of an environment depends on its Windows build, installed components, IIS configuration, application permissions and security update status.

---

## Research Architecture

iiStoolate examines several interconnected technologies within the Windows web application stack.

### HTTP Request Processing

Windows HTTP request handling and IIS are responsible for receiving, interpreting and routing incoming web traffic.

Inconsistent interpretation of request paths between application components can introduce unintended security boundaries.

### Windows Component Store

The Windows Side-by-Side component store, commonly known as WinSxS, maintains Windows components and associated system resources.

This research examines the security implications of legacy web administration components present within Windows environments.

### ASP.NET Framework

ASP.NET Framework supports dynamic server-side compilation and execution.

The research investigates whether unexpected interactions between request handling and legacy ASP.NET resources can result in unintended execution behavior.

### Execution Context

Any successful unintended execution would operate subject to the permissions and restrictions associated with the affected server-side process.

The resulting privileges are dependent on the configuration of the IIS application environment.

### Architectural Overview

| Layer | Technology | Security Relevance |
|---|---|---|
| Network | HTTP / HTTPS | Incoming request handling |
| Operating System | HTTP.sys | Windows HTTP processing |
| Web Server | Microsoft IIS | Application request routing |
| Application Framework | ASP.NET Framework | Server-side compilation |
| System Components | WinSxS | Legacy component availability |
| Security Boundary | Application Process | Execution permissions |

---

## Features

The supplied research implementation contains the following capabilities:

| Capability | Description |
|---|---|
| Environment Assessment | Investigates potentially affected server environments |
| Response Validation | Evaluates server responses for research-specific evidence |
| Execution Assessment | Investigates unintended server-side command execution |
| Interactive Execution | Contains functionality for interactive command assessment |
| Network Impact Research | Contains reverse-shell functionality for impact research |
| HTTP / HTTPS Support | Implements both transport protocols |
| Response Processing | Handles HTTP response data |
| Local Research Cache | Maintains local assessment information |
| Terminal Interface | Provides formatted command-line output |
| Standard Library | Uses built-in Python modules |

Operational exploitation instructions and remote-shell deployment examples are intentionally excluded from this public-facing documentation.

---

## Affected Environments

The project investigates Windows environments containing combinations of the following technologies:

| Technology | Research Scope |
|---|---|
| Microsoft IIS | Web server environment |
| ASP.NET Framework 4.x | Legacy application framework |
| Windows HTTP.sys | HTTP request processing |
| Windows WinSxS | Component-store resources |
| x86 Components | Referenced by the implementation |
| AMD64 Components | Referenced by the implementation |
| ARM64 Components | Referenced by the implementation |

The presence of these technologies does not automatically indicate that a system is vulnerable.

A comprehensive affected-version matrix has not been established as part of this documentation.

Individual Windows Server releases, IIS versions and security update levels must be evaluated separately before making vulnerability claims.

---

## Prerequisites

A responsible research environment should include:

- Python 3.x.
- An isolated Windows virtual machine.
- An appropriate IIS and ASP.NET Framework laboratory environment.
- Explicit authorization to conduct security testing.
- Endpoint and network monitoring capabilities.
- Virtual machine snapshots and recovery procedures.
- Separation from production systems and sensitive data.

### Dependencies

The Python implementation relies on built-in Python modules for networking, TLS communication, argument processing, local data handling and response analysis.

No external Python package requirements are declared in the supplied implementation.

---

## Research Methodology

The research is organized around the following security assessment objectives.

| Research Area | Objective |
|---|---|
| Environment Analysis | Understand installed Windows and IIS components |
| Request Handling | Examine application trust boundaries |
| Response Analysis | Evaluate unexpected application behavior |
| Execution Assessment | Determine potential execution consequences |
| Permission Analysis | Understand affected process privileges |
| Network Monitoring | Identify abnormal communication patterns |
| Defensive Validation | Evaluate security monitoring effectiveness |
| Patch Assessment | Compare behavior across security update levels |

### Research Evidence

Evidence collected during authorized testing should include:

- Windows operating system version and build.
- IIS version and installed features.
- ASP.NET Framework version.
- Installed security updates.
- Relevant application and operating system logs.
- Process execution telemetry.
- Application pool identity and permissions.
- Network monitoring results.
- Observed behavior before and after mitigation.

Research conclusions should distinguish confirmed observations from theoretical security consequences.

---

## Security Impact

If unintended remote code execution is confirmed, the potential consequences may include:

- Unauthorized server-side code execution.
- Unauthorized operating system command execution.
- Exposure of application configuration data.
- Unauthorized access to web application resources.
- Modification of application-accessible files.
- Potential remote access to the affected environment.
- Exposure of credentials accessible to the application process.
- Secondary server compromise.
- Disruption of hosted applications and services.

The ultimate impact depends on the permissions assigned to the affected process and the effectiveness of environmental security controls.

### CIA Triad

| Security Principle | Potential Impact |
|---|---|
| 🔒 Confidentiality | Exposure of application and server-accessible information |
| 🛡️ Integrity | Unauthorized modification of application resources |
| ⚡ Availability | Disruption of web services and application functionality |

### Severity Considerations

Potential severity increases in environments where application processes possess excessive privileges, access sensitive information or have unrestricted network connectivity.

A formal severity rating requires independently verified exploitability and environmental conditions.

---

## Attack Surface

This research highlights several security-sensitive areas within Windows web server environments:

- HTTP request interpretation.
- Legacy application frameworks.
- Server-side dynamic compilation.
- Windows component-store accessibility.
- Web application isolation.
- Application pool permissions.
- External process execution.
- Outbound network communication.
- Legacy administrative components.

The interaction between individually trusted system components can introduce unexpected security risks when their trust boundaries are not consistently enforced.

---

## Limitations

The following limitations should be considered when interpreting this research:

- Not every Microsoft IIS installation is necessarily affected.
- Modern ASP.NET Core environments should not automatically be considered equivalent to ASP.NET Framework environments.
- Windows security updates may change the observed behavior.
- Application pool permissions determine the potential execution privileges.
- Remote code execution does not inherently imply administrator or SYSTEM privileges.
- Network restrictions may prevent additional remote-access consequences.
- A negative assessment result does not conclusively establish that a server is secure.
- Cached assessment information may become outdated after environmental changes.
- The implementation has not been independently validated across all referenced architectures and Windows builds.

---

## Detection and Monitoring

Security teams should monitor IIS-hosted environments for unexpected application behavior and abnormal process execution.

### Potential Indicators

| Indicator | Security Relevance |
|---|---|
| Abnormal HTTP request paths | Potential request-handling abuse |
| Unexpected ASP.NET compilation activity | Unusual server-side application behavior |
| Suspicious IIS worker-process activity | Potential application compromise |
| Unexpected command interpreter execution | Possible unauthorized process execution |
| Unexpected PowerShell activity | Potential server-side scripting abuse |
| Abnormal outbound TCP connections | Potential unauthorized communication |
| Unexpected temporary-file activity | Possible unintended application behavior |
| Unusual access to Windows components | Potential trust-boundary violation |

### Recommended Monitoring Sources

| Technology | Monitoring Purpose |
|---|---|
| IIS Access Logs | HTTP request analysis |
| Windows Event Logs | Operating system activity |
| HTTP.sys Error Logs | HTTP processing abnormalities |
| Sysmon | Process and network telemetry |
| Microsoft Defender for Endpoint | Endpoint threat detection |
| Microsoft Sentinel | Security event correlation |
| Web Application Firewall | Suspicious HTTP traffic monitoring |
| EDR Platforms | Behavioral detection and response |

Indicators should be correlated with established application behavior to reduce false positives.

---

## Mitigation

Organizations operating Microsoft IIS infrastructure should consider the following defensive measures:

1. Maintain current Windows Server security updates.
2. Apply supported .NET Framework security updates.
3. Remove unnecessary legacy IIS and ASP.NET components.
4. Restrict application pool identities to the minimum required permissions.
5. Implement appropriate application-control policies.
6. Monitor unexpected child processes originating from IIS.
7. Restrict unnecessary outbound network access from web servers.
8. Maintain appropriate application and operating system logging.
9. Implement web application isolation where possible.
10. Regularly review IIS configurations against organizational security standards.

### Defense-in-Depth

| Security Layer | Recommended Control |
|---|---|
| Network | Firewall and outbound traffic restrictions |
| Web Server | IIS security hardening |
| Application | Isolation and least privilege |
| Operating System | Security update management |
| Endpoint | EDR and application control |
| Monitoring | Centralized logging and SIEM |
| Incident Response | Investigation and containment procedures |

### Official Resources

- [Microsoft IIS Documentation](https://learn.microsoft.com/en-us/iis/)
- [Microsoft Security Response Center](https://msrc.microsoft.com/)
- [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide)
- [.NET Framework Documentation](https://learn.microsoft.com/en-us/dotnet/framework/)
- [Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/)
- [MITRE ATT&CK](https://attack.mitre.org/)

---

## Researcher

<div align="center">

### Murat Mehmeti

**Cybersecurity Research | Penetration Testing | IT Security**

[![GitHub](https://img.shields.io/badge/GitHub-infinite667-181717?style=for-the-badge&logo=github)](https://github.com/infinite667)

</div>

iiStoolate is a security research project developed by Murat Mehmeti to investigate security weaknesses, application trust boundaries and potential execution risks within Windows web server environments.

### Research Interests

- Vulnerability Research
- Web Application Security
- Windows Security
- Penetration Testing
- Remote Code Execution Analysis
- Enterprise Infrastructure Security
- Threat Detection
- Security Engineering
- Defensive Security

---

## Responsible Disclosure

The purpose of this project is to advance security awareness and improve understanding of potential vulnerabilities involving Microsoft IIS and associated Windows technologies.

Previously undocumented security weaknesses should be reported privately to the relevant vendor through its official vulnerability disclosure process.

This project does not claim an original vulnerability discovery, official severity classification or confirmed affected-version range without supporting evidence.

Security findings involving Microsoft products may be submitted through the [Microsoft Security Response Center](https://msrc.microsoft.com/).

---

## Disclaimer

This project is intended strictly for:

- Educational purposes.
- Authorized penetration testing.
- Cybersecurity research.
- Defensive security analysis.
- Controlled laboratory environments.
- Vulnerability assessment.

Unauthorized testing, access or execution against third-party systems is prohibited.

The developer does not authorize or encourage malicious use of this research.

Users are responsible for obtaining appropriate authorization and ensuring compliance with applicable laws and regulations.

---

<div align="center">


**IIS Hell on Earth**

**Developed by Murat Mehmeti | infinite667**

[![GitHub](https://img.shields.io/badge/Follow-infinite667-black?style=for-the-badge&logo=github)](https://github.com/infinite667)

⭐ Star this repository if you find the research useful.

</div>

## Maintainer

Murat Mehmeti — [infinite667](https://github.com/infinite667).
