"""Verification steps for the investigation rules."""

WHY_FLAGGED = {
    'possible_data_exfiltration': 'The transfer records show a qualifying outbound volume or a completed upload marked sensitive. The destination, direction, and supporting records are cited.',
    'lateral_remote_session': 'A remote logon and a follow-on action shared the same Windows session on the destination host. The cited account and session link the records.',
    'lateral_multiple_hosts': 'The same source address and account logged on remotely to multiple hosts in the correlation window. Check whether a jump host or management service explains the pattern.',
    'login_after_failures': 'A successful sign-in followed a cluster of failures for the same account and source. The failed attempts and successful sign-in are cited together.',
    'repeated_login_failures': 'Failed sign-ins from the same source targeted the same account and host within the configured correlation window.',
    'possible_password_spray': 'One source generated password failures across several distinct accounts in a short period. Shared authentication infrastructure can produce a similar pattern.',
    'defender_protection_disabled': 'A Defender event recorded a change that disabled real-time protection. Review the policy or account responsible for the change.',
    'ioc_match': 'An IP address, domain, or hash exactly matched a loaded intelligence value. The underlying record shows where the value appeared.',
    'audit_log_cleared': 'A Windows event recorded that an audit log was cleared. Forwarded or archived copies may preserve activity from before the clear.',
    'account_created': 'A Windows audit event recorded a new account. The cited record can help identify the creating account and the account it created.',
    'local_admin_added': 'A Windows group membership event added a member to the built-in Administrators group. Review the member and the actor recorded in the event.',
    'service_installed': 'A Windows event recorded a service installation. Review the service name, executable, and identity that installed it.',
    'scheduled_task_created': 'A Windows audit event recorded a new scheduled task. Its task definition and creator can explain the trigger, executable, and run-as account.',
    'malware_alert': 'Defender logged a malware detection. Review the object and remediation details in the cited alert.',
    'remediation_failed': 'Defender logged an unsuccessful remediation attempt. Verify the error and whether the affected object is still present.',
    'execution_from_temp': 'The executable path is in a temporary directory. The parent process and file provenance can help establish whether that execution was expected.',
    'encoded_powershell': 'The PowerShell command used an encoded-command option. Review the parent process and available script-block logging to establish its purpose.',
    'inventory_added': 'An item appears in the current inventory scope and was absent from the earlier capture.',
    'inventory_removed': 'An item appears in the earlier inventory scope and is absent from the current capture.',
    'inventory_changed': 'One or more fields differ between the earlier and current captures of the same inventory item.',
}


def explain_finding(finding):
    return WHY_FLAGGED.get(finding['rule'], finding['description'])


SPIKE_NEXT_STEPS = {
    'Authentication': 'Compare successful and failed sign-ins for the same account and source. Check the logon type and adjacent identity or VPN records.',
    'Credential access': 'Check which accounts and processes read credentials. Compare with scheduled jobs or known applications, then look for sign-ins or privilege changes shortly afterward.',
    'Audit activity': 'Identify the account and object involved. Compare the audit change with approved maintenance and review forwarded logs for the surrounding interval.',
    'Privileges': 'Match the assigned privileges to the logon session and account. Review subsequent process creation and remote access in that session.',
    'Account activity': 'Verify the actor and affected account or group against approved changes. Review subsequent sign-ins and privilege use.',
    'Process activity': 'Check the parent process, command line, signer, and user. Compare with the host baseline and look for matching network activity.',
    'Network activity': 'Check destinations and owning processes against DNS, firewall, or proxy logs. Compare with expected applications and activity on nearby hosts.',
    'Web activity': 'Review request paths, response codes, and clients. Use reverse proxy, WAF, and application logs to verify what reached the origin.',
    'Configuration': 'Compare the changes with approved records. Verify the account involved and review the associated process or service activity.',
    'System activity': 'Compare service state, reboot, and maintenance records. Verify clock continuity around the interval.',
}


NEXT_STEPS = {
    'web_access_denial_burst': 'Compare the requests with reverse-proxy, WAF and application logs. Verify the actual client behind any proxy and look for successful follow-on requests.',
    'linux_audit_stopped': 'Check whether a planned shutdown or service restart explains the stop. Preserve forwarded logs and review activity before and after the audit gap.',
    'linux_identity_change': 'Confirm the account or group change against authorized administration and review related sign-in and privilege activity.',
    'linux_audit_config_change': 'Compare the audit configuration with its approved baseline and check whether forwarded data covers any changed rules.',
    'possible_data_exfiltration': 'Validate the destination and transfer scope against proxy, firewall, or storage audit records. Check for approved backups or uploads and identify the files and account before deciding on containment.',
    'lateral_remote_session': 'Verify the source address and account against approved administration. Review the cited Windows session, source endpoint telemetry, and the destination action before deciding on containment.',
    'lateral_multiple_hosts': 'Identify the system behind the source address. Compare the destination logons with approved jump host or management activity and review each host for follow-on changes.',
    'login_after_failures': 'Confirm the login with the account owner. Review session activity, identity logs, and nearby endpoint events for the same account and source address.',
    'repeated_login_failures': 'Check whether the source address targeted other accounts or hosts. Compare the failures with expected retries, scanner activity, and successful logins.',
    'possible_password_spray': 'Review the affected accounts and verify whether the source is an expected shared gateway or authentication service. Check for successful logins from the same source.',
    'defender_protection_disabled': 'Verify whether an approved policy or maintenance task disabled protection. Review Defender and endpoint telemetry for activity during the gap.',
    'ioc_match': 'Verify the indicator and its source against the original record. Check related hosts, accounts, and activity in the same time window before deciding on containment.',
    'audit_log_cleared': 'Check for an authorized log clear. Use forwarded logs, endpoint telemetry, or archived exports to reconstruct activity around the gap.',
    'account_created': 'Verify who created the account and why. Review its privileges, group membership, and first sign-in.',
    'local_admin_added': 'Identify the changed member and the account that made the change. Confirm authorization and review subsequent sign-ins and administrative activity.',
    'service_installed': 'Verify the installer and service owner against change records. Compare the executable path, signer, and hash with an approved version.',
    'scheduled_task_created': 'Review the task author, trigger, and executable. Compare those details with the approved task definition and nearby process events.',
    'malware_alert': 'Review the full Defender alert and remediation status. Correlate the object path, process, and hash with endpoint telemetry.',
    'remediation_failed': 'Check the reported remediation error and whether the affected object still appears in endpoint telemetry. Follow the case containment procedure if compromise is corroborated.',
    'execution_from_temp': 'Verify which process or configuration referenced the path. Review its signer or hash and correlate the path with parent-process and file creation events.',
    'encoded_powershell': 'Review parent-process, script-block, and endpoint logs to establish what the PowerShell process did and whether an approved workflow launched it.',
    'inventory_added': 'Compare the new item with change records and corresponding activity logs. Verify who created it, its privileges, and any executable it references.',
    'inventory_removed': 'Confirm both captures covered the same scope. Check change records and relevant logs to verify when and why the item disappeared.',
    'inventory_changed': 'Compare the exact fields in both captures and confirm the baseline was trusted. Correlate the changed item with logs between the two capture times.',
}
