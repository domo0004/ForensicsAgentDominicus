# Dominicus

`forensic_agent.py` analyzes evidence on the responder’s machine. The Dominicus desktop export includes an executive PDF, an IOC workbook, and separate evidence and events timelines. Start with the highest-priority findings, then use the source ID and record location to verify what happened. Rule matches and AI assessments are investigative leads. Assess compromise by corroborating them with the original evidence and other telemetry.

## Desktop investigation chat

On Windows, extract the ZIP, install the export dependencies in your Python environment with `python -m pip install -r requirements.txt`, then double-click **Launch-Forensic-Agent.cmd** in File Explorer. It looks for Python 3.11 or newer with Tkinter and uses an adjacent `.venv` when one is available.

You can also run this command from the project folder. Keep the Python files together. The window uses Tkinter, which is included in many Python desktop installations.

```text
python forensic_agent.py --chat
```

On Windows, select **Scan Windows logs** to collect from the host running the agent. If elevation is needed, Windows User Account Control (UAC) asks for permission. A background collector returns the results to the current dashboard. Windows may ask for administrator credentials and identify the application as Python. If you decline, the requested scan uses your current permissions. [Microsoft documentation for User Account Control](https://learn.microsoft.com/windows/security/identity-protection/user-account-control/how-user-account-control-works)

The live scan discovers local Windows Event Log channels with Windows PowerShell and checks all event IDs in the past 24 hours by default. It attempts channels with retained records and channels whose record count is unknown. It records channels that Windows reports as empty and flags access failures, unreadable records, or limits as coverage gaps. Analytic and Debug queries use Windows' oldest-first order. Other channels start with the newest events. When routine events fill the cap in a channel with detection rules, a supplemental query checks those rule-relevant IDs. [Microsoft documentation for Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1)

Windows event collection runs up to three channel queries in parallel by default. Completed channels feed findings into the dashboard while other channels are still being read. The launcher accepts `--windows-workers` with a value from `1` to `4`. Parallel host scans reserve one of four collection slots for inventory.

The default limit is 1,000 records per channel query and 250,000 reviewed Windows event records per scan. Launch with `--windows-hours` or `--windows-max-events` to change the live lookback or per-query limit. **Sources Reviewed** shows what each channel contributed and explains any gaps. Select **Scan Windows logs** to repeat the same scan from the desktop.

Windows findings cite the channel and Event Record ID so you can open the original record in Event Viewer. Saved reports include the requested time range and per-channel coverage. File digests are recorded for exported files.

You can also investigate exported files from the chat.

1. Select **Upload evidence**, **Evidence folder**, or **Upload snapshot**. The agent parses new evidence and adds its reviewed entries to **Records**, including entries without detections. Use **Add baseline** for an earlier inventory capture.
2. Select **Scan evidence** to rerun the selected file and snapshot sources. The chat suggests which leads to verify first and shows their finding IDs and source locations.
3. Ask “What should I do next?”, “Show evidence for F0001”, or “What should I check about the cleared audit log?” Follow-up questions can refer back to the findings discussed in the preceding reply.
4. Watch the progress bar and check the red **Evidence flagged** indicator for leads. The dashboard shows **Detections**, **Accounts**, **Observed IOCs**, **Malicious IOCs**, **ATT&CK** techniques, and the **Evidence timeline**. Select a row to inspect its details.
5. Use the chat or the **Actions** buttons to work with the case. Try “Show accounts”, “Filter detections for alice”, “Show evidence for F0001”, “Rescan”, or “Export timeline”. Select an Ollama or GGUF model for free-form questions about the evidence.
6. Select **Export findings** to save the current investigation’s executive PDF, workbook, and evidence timeline to a folder you choose. **Open exports** opens the latest bundle on Windows. **Save PDF** saves an additional PDF copy.

### Investigation assistant

The assistant posts high- and medium-priority leads and suggested verification steps during collection. **Records**, **Detections**, and **Malicious IOCs** update as each batch is reviewed. The live findings view shows up to the latest 300 leads from the active scan. Temporary `L` IDs are replaced by case `F` IDs when collection finishes. Canceling a scan clears its previews and preserves earlier results. Ask questions while the scan runs. Search covers reviewed records, including events that triggered no findings, and answers during collection reflect the evidence available at the time.

Select a finding and choose **Drill down…**, or ask “Show context for F0001.” The agent explains what triggered the detection and suggests a verification step. The drill-down lists the cited records plus up to six nearby collected records before and after each affected host’s detection window. If the trigger has no usable timestamp or host, context uses record order within its source. Select any row to inspect its original evidence.

Try “What have you found so far?”, “Show event 4698”, “Which accounts had failed logons?”, “Find 192.0.2.44”, “Show unverified records”, “Show review status”, or “What should I investigate next?” Use double quotes to search for a phrase. Evidence answers cite record IDs such as `E000014` and include the source, original location, and available timestamps. Ask “Show record E000014” to retrieve a cited record. In-progress findings have temporary IDs that remain searchable after receiving a case finding ID. Stopping a scan discards its search entries and preserves earlier results.

The record index stays local and is removed when the dashboard closes. Search, factual answers, and rule-based next steps work without a model. For free-form analysis of retrieved evidence, select **Ollama…** or **Choose GGUF** after completing the [model setup](#enable-the-local-ai-analyst). The model receives selected finding and record excerpts and provides cited assessment alongside the retrieved evidence.

### Investigation profiles and evidence coverage

Choose an **Investigation type** before a scan. **Automatic / broad triage** uses the evidence to identify host roles and select relevant checks. The other profiles prioritize web server compromise, identity, malware and persistence, lateral movement, exfiltration, cloud and containers, or application and database activity. Existing checks still run on the evidence they support.

Select an uploaded file, snapshot, or folder and choose **Host details…** to record the evidence host name, role, OS family and version. Rescan to apply those details. Use a distinct source or folder for each host when assigning details. The **Investigation Profile** tab shows evidence-backed, inferred, and analyst-supplied metadata. Local Windows inventory reads the OS product, version and build. Linux release files named `os-release` or `os-release.txt` can be imported alongside the host’s logs. [Windows OS inventory fields](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem) · [Linux os-release fields](https://freedesktop.org/software/systemd/man/latest/os-release.html)

Web triage reads Apache/Nginx Common and Combined access logs, IIS W3C logs, and structured HTTP records with method, request path and status. The web focus also recognizes a virtual-host prefix on Common/Combined records. Web triage correlates repeated access denials from one client across multiple paths. Linux triage reads SSH, selected syslog and systemd journal exports, and auditd records for sign-in, account changes and audit stops or configuration changes. Use `--profile web` or another CLI profile to set the focus. [Apache access log formats](https://httpd.apache.org/docs/current/en/logs.html) · [IIS W3C fields](https://learn.microsoft.com/en-us/windows/win32/http/w3c-logging) · [Linux audit logs](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/auditing-the-system_security-hardening)

Coverage includes authentication, processes and scripts, persistence, endpoint alerts, network and DNS, transfers, disk files and integrity, memory, inventory, application and database logs, and cloud, container and mail audit records. **Evidence seen** means matching records were reviewed. **Evidence needed** identifies areas for collection, including sources that require external acquisition or a tool export. The workbook includes **Evidence Hosts** and **Investigation Coverage** with source IDs. Verify each source’s time window and any collection limits in **Sources Reviewed**. [NIST forensic data sources](https://csrc.nist.gov/pubs/sp/800/86/final)

### Windows inventory

Select **Check inventory** or ask “Check inventory” to collect from the Windows host running the agent. Accept UAC if prompted to read protected inventory and Security audit records. The **Inventory** tab groups the results, and the workbook creates separate sheets for populated categories. Import a JSON inventory capture and the host’s retained Security and Application logs together to review an offline system.

- **Hosts and adapters** list the observed host name, adapter MAC addresses, and adapter state.
- **Installed software** lists registry uninstall entries from the local machine and current user, plus current-user MSIX/AppX registrations. It records the declared publisher and product version. When a registration names an accessible local file, the agent displays that file’s Windows Authenticode result, signer subject, issuer, thumbprint, certificate validity dates, and file version. MSIX/AppX publisher data comes from the package registration. [Windows uninstall registry properties](https://learn.microsoft.com/en-us/windows/win32/msi/uninstall-registry-key) · [Get-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature)
- **Software installation time** comes from a successful MsiInstaller Application event 1033 when the product and version match. The registry install or service date is a separate field. [Windows Installer event logging](https://learn.microsoft.com/en-us/windows/win32/msi/event-logging)
- **Scheduled tasks** display the recorded UTC creation time and creating account from Security event 4698, when retained. The task’s declared author, registration date, and run-as account appear in separate fields. Rows sourced only from audit logs describe recorded events. [Security event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698) · [Task registration metadata](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/4b178ab9-afd9-46e1-88c6-fa3bda613121)
- **Startup** lists machine and current-user Run and RunOnce entries and the current-user and common Startup folders. It displays commands, paths, and available file-signing metadata. [Windows Run and RunOnce keys](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)

Inventory audit queries review up to `--windows-max-events` retained matching records per channel. Review **Sources Reviewed** for audit access or collection gaps. The workbook preserves source and record references for matched events.

### Network activity

Select **Check inventory** or **Parallel host scan**, then open **Inventory → Network Activity**. The live snapshot includes TCP connections and listeners, UDP endpoints, owning process IDs and names when available, adapter addresses, IPv4 and IPv6 configuration, DNS and DHCP settings, DNS client cache, routes, neighbor cache, interface counters, network and firewall profiles, and visible SMB connections and sessions.

The collector preserves the original output from `netstat -ano` and `ipconfig /all`. Select **Open record** on any network row to inspect its underlying evidence. Long command output is preserved in **Logs Investigated**, and structured observations appear in the workbook’s **Network Activity** sheet. Ask the chat **“Show network activity”**, **“Show listening ports”**, or **“Show DNS cache”**. [netstat](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat) · [ipconfig](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/ipconfig) · [Windows DNS client cache](https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclientcache)

Available Windows Filtering Platform events, Sysmon connection and DNS events, recognized outbound flow records, and Volatility NetScan artifacts also appear in this view with their evidence sources. Historical coverage depends on the retained telemetry collected or imported into the case. [Windows Filtering Platform auditing](https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging) · [Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)

### Investigation controls

- **Stop investigation** stops the active evidence, Windows event, inventory, or memory scan, including its pending IOC lookups. When collection has finished and the background export is still running, the button stops that export and preserves the completed findings.
- **Memory analyzer…** opens an already acquired Windows memory image. It hashes the image and runs Volatility 3 offline to collect active processes, process scan results, command lines, and network artifacts. Install Volatility 3 in the same Python environment with `python -m pip install volatility3`, or install the `vol` CLI on PATH. Put the matching Windows symbols in a local directory and set `FORENSIC_VOLATILITY_SYMBOLS` to that directory before launching. Tool or symbol failures appear under coverage gaps. [Volatility 3 CLI documentation](https://volatility3.readthedocs.io/en/stable/vol-cli.html)
- **File integrity…** opens a separate window with **Recent system activity** and **SHA-256 baseline monitor**. For recent activity, set the lookback in hours and select **Scan local drives**. On Windows it enumerates fixed local drive roots and reports file and folder creation and modification times in UTC. It reads filesystem metadata, skips links and reparse points, and counts unreadable paths. The first 1,000 matches appear in the window and **Export activity…** saves all matches for that run. **Stop file scan** retains partial results. The baseline monitor compares a selected path with a session SHA-256 baseline every 30 seconds. Both tools run independently of the investigation.

- **Parallel host scan** starts Windows event logs, inventory, and recent file activity together. Windows collection uses one UAC prompt and up to three event channel slots plus a reserved inventory slot. The file activity scan uses its selected lookback and yields between batches while investigation collection is active. Windows logs and inventory publish to the same investigation and reuse overlapping audit records. File activity stays in its own window and exports separately. **Stop investigation** stops an active parallel collection and the file scan it started. If file activity is still running after Windows collection finishes, stop it from its own window.
- **Enable OSINT…** uses a VirusTotal API key for the current window. Subsequent scans look up eligible IP addresses, domains, and SHA-256 values from findings. Results appear in indicator details, chat, and the **OSINT Results** worksheet. Local IPs and common internal domain suffixes are skipped. VirusTotal may add queried indicators to its shared dataset. Enable this feature only for evidence approved for sharing. The provider’s quota and lookup failures appear in the results. To use an existing environment key, set `FORENSIC_VT_API_KEY` and launch with `--osint`. [VirusTotal API overview](https://docs.virustotal.com/docs/api-overview)

To open the window with the demo already selected, run this command and select **Scan evidence**.

```text
python forensic_agent.py --chat demo/auth.log demo/windows.jsonl demo/current.json --baseline demo/baseline.json
```

## Import host snapshots

Select **Upload snapshot…** to choose one or more local files and start an offline investigation. Select **Snapshot folder…** to investigate a collection folder, extracted image, or read-only forensic mount. The workbook identifies the source file or archive member for each imported record.

| Format | How to investigate |
| --- | --- |
| Windows events | Open native `.evtx`, `.evt`, or `.etl` exports on Windows, or import Windows Event XML, JSON, CSV, or TSV. Native files use `--windows-max-events` per file. The live lookback applies only to live collection. |
| Host inventories and text logs | Import JSON inventories, JSON Lines, NDJSON, CSV, TSV, or text logs. |
| Archives | Open ZIP, TAR, OVA, and TAR compressed with gzip, bzip2, or xz. Individual supported files compressed with these codecs also work. Archive members are read without bulk extraction. Extract nested archives into a folder for import. |
| Disk and VM images | Import exported artifacts or use **Snapshot folder…** on a read-only mount. This applies to VHD/VHDX, VMDK, VDI, QCOW2, E01, RAW, IMG, ISO, and similar disk formats. Selecting the image file records it as a source with a coverage gap. |
| Memory, saved VM states, and other containers | Use your acquisition or forensic tool to export the artifacts, then import that collection. This applies to VMEM, VMSS, VMSN, DMP, MEM, WIM, 7z, and RAR. |

The archive scan has a 512 MiB container and expanded-read limit. The ordinary case and per-file limits apply to its evidence members. For larger collections, select the relevant files from an extracted copy. **Sources Reviewed** and the executive report record coverage gaps.

## ATT&CK and threat intelligence

MITRE ATT&CK Enterprise is a knowledge base of observed adversary behaviors. The agent uses technique IDs, names, and tactics to explain findings such as repeated authentication failures, possible password spraying, account changes, service or task creation, audit log clearing, and disabled real-time protection. Each mapping describes behavior consistent with a technique. Verify it against the cited event or inventory record. [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

Every reviewed record starts as **Unverified**. A linked finding changes the record to **Detection rule match** or **Threat intelligence match**, with intelligence matches taking precedence when both apply. Review these statuses in chat and in the **Logs Investigated** worksheet. Corroborate matches against surrounding activity before concluding that a host or account was compromised.

Select **Upload IOC list** or pass `--intel` to load a local CSV, TSV, JSON, or JSON Lines feed. The importer accepts `type` and `value` fields, indicator-value fields, and dedicated columns such as **SHA-256**, **SHA-1**, **MD5**, **IP Addresses**, **Hosts**, and **Domains**. Hosts and Domains cells can contain multiple values. Valid values appear in **Malicious IOCs** as **Loaded**.

**Observed IOCs** lists IPv4 and IPv6 addresses, DNS and account domains, and hashes extracted from reviewed evidence. The tab updates during collection and groups duplicate values by type, showing the record count and origin. **Open record** jumps to the first occurrence. Filter by an address, domain, algorithm, or enter `hashes` to see all digest types. Recognized labels include MD5, SHA-1, SHA-2, SHA-3, BLAKE, IMPHASH, NTLM, ssdeep, TLSH, and JA3/JA4. Unlabeled hex digests show their bit length. An observation carries no threat verdict. A feed entry appears here once it is independently found in evidence.

Sandbox feeds retain context such as the original verdict, score, submitted filename, report reference, and source row in IOC details and workbook exports. An exact match based solely on a sandbox report is a medium-priority lead. The importer preserves numeric feed verdicts as supplied.

**Origin** labels in Records and Malicious IOCs distinguish **Uploaded file**, **Investigation**, and an uploaded IOC matched during the investigation. IOC details also show whether the matching records came from an uploaded file or local collection. The workbook preserves these labels.

Select **Scan records for IOCs** after importing evidence or collecting events. It checks retained records for exact normalized matches, links new findings to the original record, and adds the findings to the timeline and export. Unobserved entries keep the **Loaded** status. You can also use **Scan Windows logs** to collect fresh local events and check the active IOC list. A match can be a mention in the record, so verify what role the indicator played. Rules and local match lists run offline. Sysmon network and DNS coverage depends on the telemetry enabled on the host. [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)

```csv
type,value,source
ip,192.0.2.44,Synthetic incident exercise
```

Try the synthetic case with its IOC list and export both files from the command line.

```text
python forensic_agent.py demo/auth.log demo/windows.jsonl demo/current.json --baseline demo/baseline.json --intel demo/indicators.csv --export-dir reports
```

Completed module scans accumulate in the open dashboard. Findings and evidence references retain their IDs as new scans are added. Each scan retains its own evidence scope, so scans with overlapping scope can contain the same original events. Adding or removing an input affects subsequent scans. The desktop makes findings available when collection finishes and builds the updated bundle under `reports/` in the background. If a newer scan finishes before the background export completes, the exporter switches to the latest case. Use **Export findings** to save a copy to a location you choose. The CLI creates a bundle when `--export-dir` is supplied. Partial scans also export their findings and coverage gaps.

| Output | Contents |
| --- | --- |
| `executive-report.pdf` | IOC list, recommendations, accounts linked to high-severity findings, and high-severity events with evidence references. |
| `ioc-workbook.xlsx` | **Findings** lists all severities and their evidence references. **Logs Investigated** contains every reviewed record, including the rendered XML for live Windows events. **Users**, **IP Addresses**, **Domains**, and **Artifacts** contain separate analyst views. **Observed IOCs** contains one row per indicator and evidence record. **Malicious IOCs** contains exact matches and, in desktop exports, the active loaded list. **Sources Reviewed** tracks scan, module, and source provenance. Inventory, lateral movement, and exfiltration sheets appear when they have data. |
| `evidence-timeline.csv` | Chronological evidence cited by findings, including timestamps where available, hosts, observed accounts, source locations and hashes, finding IDs, ATT&CK techniques, matched indicators, and evidence excerpts. A record referenced by several findings has one row. |
| `events-timeline.csv` | Reviewed log events with no finding linked. Includes the time basis, activity category, event description and ID, host, accounts, and source locator. |

## Run the demo

Use Python 3.11 or newer. The rules use the Python standard library. From the directory containing the script and `demo/`, run this in PowerShell, Command Prompt, or a Unix shell. Use `py -3` in place of `python` if your Windows installation uses the Python launcher.

```text
python forensic_agent.py demo/auth.log demo/windows.jsonl demo/current.json --baseline demo/baseline.json --out demo-report.json
```

The synthetic case produces seven findings, including a successful SSH login following five failures, a cleared Windows Security log, and a service path that changed between inventory captures. The JSON report includes SHA-256 digests of the bytes read, UTC timestamps when available, and specific line numbers or JSON pointers. An empty pointer refers to the root JSON object. `--out` creates a new file and rejects existing paths. Omit `--out` to write JSON to standard output.

## Analyze a case

```text
python forensic_agent.py evidence/ --baseline previous-inventory.json --out case-report.json
```

Keep the report outside the evidence directory. Source files are opened read-only. When traversing directories, the agent reads supported filenames and skips linked directories and linked files. It processes up to 2,048 files and 250,000 records per run, with a default limit of 32 MiB per file. Use `--max-file-mib` for larger exports within the supported range, or split the export at record boundaries. Pass the desired files explicitly when you need unsupported files to be reported as skipped.

| Evidence | Supported input and coverage |
| --- | --- |
| Windows events | Native event exports on Windows, Windows Event XML, a JSON array, a JSON object with an `events` array, newline-delimited JSON, CSV, or TSV. Rules cover selected Security, System, Sysmon, and Defender events. |
| Linux SSH | Plain `.log` and `.txt` files, including uncompressed `auth.log`, `secure`, and their numeric rotations. The parser recognizes `sshd` and `sshd-session` accepted and failed login lines with an ISO timestamp or a traditional syslog prefix. |
| Host snapshots | JSON inventory exports of accounts, services, scheduled tasks, startup items, and processes. An optional older capture shows additions, removals, and changes to durable inventory. See [Import host snapshots](#import-host-snapshots) for archive and image coverage. |

### Authentication correlation

By default, five failures within ten minutes for the same host, protocol, user, and source IP generate a finding. A subsequent successful login in that window generates a higher-priority finding. Windows correlation uses network and remote-interactive logons. Events with incomplete source identity or timestamps, or loopback or unspecified addresses, are excluded from correlation. The report counts these exclusions. Identical observed login identities, results, timestamps and record IDs count once. Without a record ID, identical events in the same timestamp are conservatively counted once.

Use `--auth-threshold` and `--auth-window-minutes` to tune the rule. Supply `--assume-offset=-05:00` for offset-free timestamps when the source offset is known. Traditional syslog also needs `--syslog-year 2026`. Process logs spanning different years or offsets in separate runs, or normalize their timestamps first. Offset-aware timestamps are converted directly to UTC.

### Lateral movement

Select **Lateral movement** or ask “Show lateral movement” in chat. The findings show source IP, account, destinations, evidence references, and ATT&CK mappings. To see patterns across systems, import the **Security** log exports from the affected hosts together and scan them as one investigation. **Scan Windows logs** collects the local host’s events.

- A Windows network or RDP logon (4624 type 3 or 10) is linked to an action on the same destination and Logon ID within 15 minutes. The rule checks service installation (4697), scheduled task creation (4698), audit log clearing (1102), and successful administrative SMB share access or access checks (5140 or 5145). SMB requires a network logon and a matching source address. The rule recognizes captured Windows startups and logoffs as session boundaries. [Windows Security event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- The same identifiable Windows account reaching at least three destination hosts from one IP within 15 minutes is a separate lead. Source IPs can be shared by jump hosts, gateways, or management systems. Confirm how the source and account were used. [MITRE ATT&CK Remote Services](https://attack.mitre.org/techniques/T1021/)

Same-session findings are high priority when they include an audit log clear or an exact match to loaded threat intelligence. Other movement findings are medium priority. Review the **Lateral Movement** worksheet and evidence timeline for linked records. The executive PDF includes high-priority findings.

Keep the logon IDs, source addresses, account fields, and audit keywords in the event export. Native event imports and live queries are subject to `--windows-max-events`. If the scan reports a record limit, increase it or narrow the collection to the incident window.

### Data exfiltration

Import firewall, proxy, cloud audit, or Zeek connection records with outbound byte counts. Then select **Data exfiltration** or ask “Show data exfiltration.” The view shows the source, destination, number of bytes sent, and linked evidence. Standard formats include JSON, JSON Lines, CSV, TSV, and tab-separated or JSON-lines Zeek `conn.log` exports. Typical firewall fields are `SourceIP`, `DestinationIP`, `SentBytes`, `ReceivedBytes`, and `StartTime`. Zeek records use `id.orig_h`, `id.resp_h`, `orig_bytes`, `resp_bytes`, and `ts`. [Microsoft CommonSecurityLog reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog) · [Zeek connection log](https://docs.zeek.org/en/current/logs/conn.html)

The scan looks for at least 100 MiB sent from one source to the same external endpoint within 15 minutes. When all receive counts are available, the outbound total must be at least three times the inbound total. It also checks for completed uploads whose records explicitly label the data sensitive. A destination match against loaded threat intelligence raises a qualifying lead to high priority. An ordinary connection event without byte counts contributes no transfer volume. Corroborate leads against approved backups or uploads and the underlying network or audit records.

Supply an explicit `direction` of `outbound` or `egress` for publicly addressed source systems, or preserve Zeek's `local_orig` and `local_resp` fields. The scanner can infer direction when the source IP is in a private LAN range and the destination is external. Provide final flow counters or individual upload records. A flagged transfer includes its time range, route, totals, and up to 40 cited records. **Logs Investigated** includes the full set of reviewed records.

```json
{"timestamp":"2026-12-10T15:14:22Z","source_ip":"10.0.0.12","destination_domain":"storage.example.net","direction":"outbound","operation":"upload","status":"completed","bytes_sent":8257312,"sensitivity":"confidential","destination_service":"cloud storage","source_user":"analyst"}
```

### Evidence graphics

- **Evidence timeline** groups cited records by UTC time. Select a bar to inspect records from that interval.
- **Lateral movement** shows the source IP and destination hosts of the selected finding. Select an endpoint to open its cited event.
- **Data exfiltration** compares the largest flagged outbound transfers. Select a bar to open the corresponding finding.

The graphics follow the table filters and appear when the view has evidence.

### Events Timeline

Open **Events Timeline** after a scan to review log activity with no finding linked. The overview shows event totals, common activity types, and busiest observed days. Filter by activity, host, account, date, or an exact ID such as `event 4624`. Select **Open record** to inspect the source message. Ask the chat to `Summarize the events timeline` for the case overview.

Choose **By hour** or **By day** to chart event volume. The host and event-type menus filter the chart and the records below it. **Earlier** and **Later** move to another window with recorded events. Select a bar to open the records for that hour or day. The chart keeps a UTC series and individual source-local clocks separate. Empty bins indicate gaps in the recorded activity.

For a selected spike, **Include flagged events** adds matching findings from that interval to the record list. **Export spike…** saves the displayed scope in a CSV with interval boundaries, record IDs, source locators and SHA-256 values where available, and linked finding IDs. [NIST forensic guidance](https://csrc.nist.gov/pubs/sp/800/86/final)

Selecting a bar also posts a spike review in the Dominicus chat. It shows the leading event types and their shares, compares the count with the preceding interval, and lists detections with evidence in the selected time and host scope. Select a record ID or finding ID in the response to inspect it. Recommended checks follow the dominant activity and any related findings. Source-local explanations use the selected source clock. A configured local model can add a cited assessment using the event-group counts and related findings.

The timeline sorts UTC events oldest first. Local times with an unknown offset are ordered within each source, followed by records without usable times. A later IOC match moves the linked event into the **Evidence timeline**. **No finding linked** describes the scan result. Use **Export** to save both timelines. [Windows audit event reference](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)

### Windows event export

Use **Upload evidence** to open a Windows Event Viewer CSV with **Date and Time**, **Source**, **Event ID**, and **Task Category**. The importer accepts a named **Message** column and the extra unlabeled message column present in some exports. Quoted multiline messages stay with their original event and CSV line range. In **Records**, select an event to see the parsed Windows fields and the original message. Filter by `event 4624` to show one event ID. [Windows Security logon event fields](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)

When the CSV omits the host or UTC offset, the Records tab shows the original local timestamp and leaves the host blank. If you know those details, select the file, open **Host details…**, enter the host and export UTC offset, and rescan. For the CLI, use `--assume-offset=-05:00` with the confirmed offset. Event Viewer’s English month/day/year date format is supported. Native EVTX and event XML can preserve additional event metadata.

The structured format uses `timestamp`, `host`, `channel`, `provider`, `event_id`, and `record_id`. The importer also recognizes headers such as **Event Time**, **Computer Name**, **Log Name**, **Event ID**, **User Name**, **Source IP Address**, **Destination IP Address**, and **File Path**. It routes known fields to the relevant modules and preserves the original fields in Records and the workbook. Put Windows event fields under `event_data` in JSON or in top-level CSV columns. Preserve the channel and named event data so the rules can interpret the record. To prepare portable input from a saved Windows event log, this PowerShell example creates one JSON object per line.

```powershell
Get-WinEvent -Path 'C:\evidence\Security.evtx' -Oldest | ForEach-Object {
    $event = $_
    [xml]$eventXml = $event.ToXml()
    $data = @{}
    foreach ($node in $eventXml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
        $name = $node.GetAttribute('Name')
        if ($name) { $data[$name] = $node.InnerText }
    }
    foreach ($node in $eventXml.SelectNodes("//*[local-name()='UserData']//*[not(*)]")) {
        if (-not $data.ContainsKey($node.LocalName)) { $data[$node.LocalName] = $node.InnerText }
    }
    [ordered]@{
        timestamp = $eventXml.Event.System.TimeCreated.GetAttribute('SystemTime')
        host = $event.MachineName
        channel = $event.LogName
        provider = $event.ProviderName
        event_id = $event.Id
        record_id = $event.RecordId
        keywords = [string]$eventXml.Event.System.Keywords
        event_data = $data
    } | ConvertTo-Json -Compress -Depth 5
} | Set-Content -LiteralPath 'C:\exports\security.jsonl' -Encoding utf8
```

### Snapshot inventory format

Alongside the original inventory scopes, a capture can include `network_adapters`, `software`, `scheduled_tasks`, and `startup_items`. Items use a `name` and fields such as `mac_address`, `version`, `publisher`, `install_date`, `signature_status`, `certificate_subject`, `author`, `registration_date`, `run_as`, and `startup_location`. For tasks, preserve the full Windows task path as the name so the agent can match the Security event.

```json
{
  "host": "workstation-01",
  "captured_at": "2026-12-09T15:15:00Z",
  "inventory": {
    "services": [{"name": "Inventory Agent", "path": "C:\\Program Files\\Inventory\\agent.exe", "enabled": true}],
    "scheduled_tasks": []
  }
}
```

Use one capture per host and inventory category for each side of the comparison. Item names identify records within each category. Use the same names and collection scope in both captures. An empty array means the category was collected and empty. An omitted category means its coverage is unknown. Comparable fields include `path`, `command_line`, `sha256`, `enabled`, `start_type`, `user` and `privileged`. Supply comparable values on both sides. Processes are scanned for path and command-line indicators. Their transient inventory is excluded from change comparisons. Snapshot times bound when a change was observed.

Tabular inventory exports can identify rows with an **Inventory Type** column containing **Installed Software**, **Network Adapters**, **Scheduled Tasks**, or **Startup Entries**. Include **Computer Name**, the item name, and any available metadata such as **Version**, **Publisher**, or **MAC Address**. Use an inventory JSON document with declared scopes for before-and-after comparisons.

## Enable the local AI analyst

If Ollama is installed, run it with cloud features disabled and its default loopback address `127.0.0.1:11434`. Then select **Ollama…** in the dashboard to use an installed model, or pass `--ollama MODEL` to the launcher. Choose a model that fits available system or GPU memory. The agent uses Ollama's local API and checks for an installed model before sending selected evidence. [Ollama local configuration](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features)

To start Ollama on Windows in local-only mode, run the following in PowerShell and leave that window running while using the model.

```powershell
$env:OLLAMA_NO_CLOUD = '1'
$env:OLLAMA_HOST = '127.0.0.1:11434'
ollama serve
```

### Direct GGUF inference

Install the optional `llama-cpp-python` package and obtain an instruction-tuned GGUF model with an embedded chat template and support for an 8,192-token context. These are setup steps. Inference loads the model from disk on the CPU and requires no network connection or API key. The upstream installation guide includes CPU wheels and build prerequisites. [llama-cpp-python installation and API](https://github.com/abetlen/llama-cpp-python)

```text
python -m pip install llama-cpp-python --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu
python forensic_agent.py demo/auth.log demo/windows.jsonl --model /path/to/model.gguf --ask "What evidence supports possible account compromise?" --out ai-report.json
```

With `--model` alone, the model summarizes priorities. With `--ask`, it answers a case question from a bounded subset of rule findings and excerpts. Each model assessment must cite a supplied finding ID. The model has no tool access, and the script does not execute its output. Review the `ai_assessment` section alongside `findings`. Evidence excerpts and model output may contain sensitive case data, so store reports with your incident evidence.

Exit code `0` means the requested processing completed. `1` means the report is partial, the optional model failed, or the report could not be written. Check `input_issues` and `ai_assessment.status`. `2` indicates an invalid command line. Unsupported event formats and rules with no matches may yield zero findings, so check the reported counts and evidence coverage when interpreting a quiet report.
