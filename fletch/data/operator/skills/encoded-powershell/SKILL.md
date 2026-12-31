---
name: encoded-powershell
version: 1.0
attack: [T1059.001, T1027.010, T1562.001]
description: PowerShell started with an encoded command (-enc, -EncodedCommand); tell an attack launcher (Empire, Cobalt Strike and the like) from a management tool
triggers: ["-enc ", "-encodedcommand", "-w hidden", AmsiUtils, amsiInitFailed, cachedGroupPolicySettings]
tools: [block_destination, isolate_host]
report_sections: [Summary, Evidence, Verdict, Next steps]
---
An encoded command is not proof of anything: Ansible, Intune and other management tools use one all day. What it does and
what started it decide. Walk the flow from Q1 to an end node, answering each question with tool output.

Q1  Did PowerShell start, or was a service set to start it, with an encoded command?   source: process creation (Sysmon 1, 4688), service installs (7045, 4697)
    yes -> Q2    no -> U2    missing -> U1
    Check: powershell[^ ]* .*-e[a-z]* +"?[A-Za-z0-9+/=]{40,}
Q2  Does a logged script (4104) reach into PowerShell's own defences: AmsiUtils, amsiInitFailed, or cachedGroupPolicySettings (which switches script logging off)?   source: PowerShell operational log
    yes -> Q3    no -> Q4    missing -> Q4
    Check: EventID=4104 .*(?:AmsiUtils|amsiInitFailed|cachedGroupPolicySettings)
Q3  Did powershell.exe then open a connection to another machine, inside or outside the network?   source: network connections (Sysmon 3) with process
    yes -> M1    no -> M2    missing -> M2
    Check: EventID=3 NetworkConnect Image="[^"]*(?:powershell|pwsh)\.exe".*DestinationIp=(?!"?(?:127\.|::1))
Q4  Was it started by a script host (wscript, cscript, mshta), by an Office program, or by a service whose own command is the encoded one?   source: ParentImage of the PowerShell process; service installs
    yes -> Q5    no -> Q6    missing -> Q6
    Check: (?:Image="[^"]*powershell\.exe".*ParentImage="[^"]*\\(?:wscript|cscript|mshta|winword|excel|powerpnt|outlook|onenote)\.exe"|ServiceInstalled .*powershell[^ ]* .*-e[a-z]* +"?[A-Za-z0-9+/=]{40,})
Q5  Did powershell.exe connect to an address the inventory does not approve for this host?   source: network connections (Sysmon 3); the asset inventory
    yes -> M1    no -> S1    missing -> S1
Q6  Does an inventory or change record name this job: this host, and the account or the machine it came from?   source: the asset inventory; the logon before it (4624)
    yes -> B1    no -> S1    missing -> S1
M1  malicious: an encoded launcher that called out. An internal address does not clear it: attackers relay through hosts inside.
    Next steps: [change] block the destination; [probe] isolate the host; [read] look for the same destination, service or script on other hosts; [read] find what delivered it.
    Respond: block_destination(host=target, address=destination), isolate_host(host=target)
M2  malicious: an encoded launcher that switches off PowerShell's defences; no connection was logged.
    Next steps: [probe] isolate the host; [read] find what delivered it and what it started.
    Respond: isolate_host(host=target)
S1  suspicious: an encoded command nobody has explained. Say what started it and who to ask.
B1  benign: a management job the inventory names. Cite that line and the line that ties this run to it.
U1  unknown: no process or service logging. Name the missing source (Sysmon 1, 4688, 7045).
U2  unknown: no encoded command here, which clears nothing. Say what ran; a person or another skill decides.

Say in your report which end node you reached. What the script or the service calls itself ("Updater") explains nothing.
