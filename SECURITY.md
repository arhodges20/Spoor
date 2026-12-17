# Security and responsible use

**For lab networks you own or are authorized to test. Spoor generates suspicious activity on
purpose.**

## Responsible use

Spoor is a training tool for defenders. Use it only on machines and networks you own or have
written permission to test. It is designed to be hard to misuse:

- it only runs commands from its bundled, reviewed technique library (never user-supplied text),
- it refuses public IP addresses and anything outside your configured lab CIDRs,
- all "C2" traffic goes to Spoor's own sink or to `*.invalid` domains that cannot resolve,
- techniques never dump credentials, tamper with security tools, clear logs or destroy data,
- every change it makes on a host is cleaned up.

Even so, Spoor deliberately triggers security alerts. Tell your SOC/MSSP before running it on any
network that is monitored by someone other than you, and snapshot lab VMs before first use.

Protect the Spoor host: it stores (encrypted) admin credentials for your lab machines. Keep the
data volume and `SPOOR_SECRET_KEY` private, use a strong `SPOOR_ADMIN_PASSWORD`, and don't expose
port 8000 outside the lab. The UI signs in with a session cookie (HttpOnly, SameSite=Strict,
12 hours, signed with a key derived from the data-volume key). Scripts use HTTP Basic auth on
`/api/*`. Failed sign-ins (page or API) are limited to 5 per minute per IP. Both travel over
plain HTTP, so put Spoor behind a TLS reverse proxy if your lab network isn't trusted.

**Agent mode.** The agent is a lab-only implant you install on purpose. Its traffic is HMAC-signed
in both directions (tamper-evident, replay-protected) but **not encrypted**: commands are visible
on the wire. It runs only commands that match its embedded, YAML-generated templates and refuses
anything else, so a compromised or impersonated Spoor server can't make it run arbitrary text.
Its secret is DPAPI-protected on the target and Fernet-encrypted in Spoor's database. The
optional `spoor-agent` account is a local admin denied interactive and RDP logon; its password
exists only in Task Scheduler. Uninstall (or 7 days without contact) removes the task, folder
and account.

## Reporting a vulnerability

If you find a way to make Spoor (or its agent) run commands outside its library, reach hosts outside its scope
guard, send traffic outside the lab, leak stored credentials, or skip cleanup, please report it
privately via GitHub's **Report a vulnerability** (Security → Advisories) on this repository
rather than opening a public issue. Include steps to reproduce and the Spoor version.

We aim to acknowledge reports within 7 days.

## Supported versions

Only the latest release receives security fixes.
