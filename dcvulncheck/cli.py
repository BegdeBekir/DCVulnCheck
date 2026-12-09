"""DCVulnCheck — domain-controller weaknesses that other tools do not cover on their own: noPac (CVE-2021-42278/42287,
a TGT without PAC), BadSuccessor (dMSA on Windows Server 2025), end-of-life DC operating systems, RODC password
replication that caches admin credentials, fake or leftover DCs in the replication topology, and the security policy
that actually applies to the DCs (ZeroLogon enforcement and exemptions, NTLMv1 / LM, anonymous access, dangerous user
rights) read from the GPOs on SYSVOL.

Read-only: LDAP searches, SYSVOL file reads and two Kerberos AS-REQs per DC for the audit account itself."""
from __future__ import annotations

import functools
import re
import socket
import struct

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _dns as dns
from . import _gpo as gpo
from . import _krb as krb
from . import _ldap as L
from . import _ntlm as ntlm
from . import _sd as SD
from . import _winver as winver

UAC_SERVER_TRUST, UAC_PARTIAL_SECRETS, UAC_DISABLED = 0x2000, 0x04000000, 0x2
DMSA_CLASS = "0feb936f-47b3-49f2-9386-1dedc2c23765"
SERVICE_SIDS = {"S-1-5-19", "S-1-5-20", "S-1-5-6", "S-1-5-17", "S-1-5-32-568"}   # LOCAL / NETWORK SERVICE, SERVICE, IUSR, IIS_IUSRS
RODC_DENY_DEFAULT = {"S-1-5-32-544": "Administrators", "S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators",
                     "S-1-5-32-551": "Backup Operators", "-572": "Denied RODC Password Replication Group"}

# user rights that hand a DC to whoever holds them (GptTmpl.inf [Privilege Rights])
RIGHTS = {
    "seenabledelegationprivilege": ("high", "can mark accounts trusted for (unconstrained) delegation"),
    "setcbprivilege": ("high", "acts as part of the operating system"),
    "secreatetokenprivilege": ("high", "can forge access tokens"),
    "sedebugprivilege": ("high", "can debug LSASS and read its secrets"),
    "seloaddriverprivilege": ("high", "can load kernel drivers"),
    "setakeownershipprivilege": ("high", "can take ownership of any object or file"),
    "sebackupprivilege": ("high", "can read NTDS.dit and the registry hives regardless of permissions"),
    "serestoreprivilege": ("high", "can overwrite any file or registry key"),
    "sesyncagentprivilege": ("high", "can read every object and attribute of the directory"),
    "seassignprimarytokenprivilege": ("medium", "can start processes under other tokens"),
    "seimpersonateprivilege": ("medium", "can impersonate tokens (potato-style escalation to SYSTEM)"),
    "seinteractivelogonright": ("medium", "can log on locally to the DCs"),
    "seremoteinteractivelogonright": ("medium", "can log on to the DCs over RDP"),
}

# (registry key, value, check, severity, bad(value) -> bool, title, why, fix)
SETTINGS = [
    (r"System\CurrentControlSet\Services\Netlogon\Parameters", "FullSecureChannelProtection", "dc-zerologon-enforcement-off", "high",
     lambda v: v == 0, "ZeroLogon enforcement turned off on the DCs (FullSecureChannelProtection = 0)",
     "vulnerable Netlogon secure channels are accepted from every machine (CVE-2020-1472)", "Remove the value (enforcement is the default)."),
    (r"System\CurrentControlSet\Services\Netlogon\Parameters", "VulnerableChannelAllowList", "dc-zerologon-allowlist", "high",
     lambda v: bool(v), "Accounts exempted from ZeroLogon protection (VulnerableChannelAllowList)",
     "the listed principals may still use the vulnerable Netlogon secure channel (CVE-2020-1472)",
     "Fix or retire the legacy devices and remove the allow list."),
    (r"System\CurrentControlSet\Services\Netlogon\Parameters", "RequireSignOrSeal", "dc-netlogon-unsealed", "medium",
     lambda v: v == 0, "Netlogon secure channel signing / sealing not required (RequireSignOrSeal = 0)",
     "secure-channel traffic can be read or tampered with", "Set 'Domain member: Digitally encrypt or sign secure channel data (always)'."),
    (r"System\CurrentControlSet\Control\Lsa", "NoLMHash", "dc-lm-hash-stored", "medium",
     lambda v: v == 0, "LM hashes stored for new passwords (NoLMHash = 0)",
     "LM hashes of passwords up to 14 characters crack in minutes once NTDS.dit or a backup is read",
     "Enable 'Network security: Do not store LAN Manager hash value on next password change' and reset passwords."),
    (r"System\CurrentControlSet\Control\Lsa", "RestrictAnonymousSAM", "dc-anonymous-sam", "medium",
     lambda v: v == 0, "Anonymous enumeration of SAM accounts allowed (RestrictAnonymousSAM = 0)",
     "null sessions can list domain users and groups", "Set 'Network access: Do not allow anonymous enumeration of SAM accounts'."),
    (r"System\CurrentControlSet\Control\Lsa", "EveryoneIncludesAnonymous", "dc-everyone-includes-anonymous", "medium",
     lambda v: v == 1, "Everyone permissions apply to anonymous users (EveryoneIncludesAnonymous = 1)",
     "anything granted to Everyone (including Pre-Windows 2000 Compatible Access) is open to null sessions",
     "Disable 'Network access: Let Everyone permissions apply to anonymous users'."),
]
LMCOMPAT = (r"System\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel")


class Audit:
    def __init__(self, host, c, d: ad.Domain, args) -> None:
        self.host, self.c, self.d, self.args = host, c, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.dcs: list = []
        self.names: dict = {}
        self.maq = None
        self.fake: set = set()

    def find(self, check, title, sev, detail, fix, ev=None, port=389):
        self.findings.append(core.Finding(self.host, port, check, title, sev, detail, ev or {}, fix))

    def row(self, kind, name, detail, status="", **kw):
        r = {"host": self.host, "domain": self.d.dns, "kind": kind, "name": name, "detail": detail, "status": status}
        r.update(kw)
        self.rows.append(r)

    def name(self, sid: str) -> str:
        return SD.sid_name(sid, self.d.sid, self.names)

    def sid_of_dn(self, dn: str) -> str:
        if dn in self.names:
            return self.names[dn]
        sid = ""
        cn = dn.split(",")[0][3:] if dn.upper().startswith("CN=") else ""
        if cn.startswith("S-1-"):
            sid = cn
        else:
            try:
                r = self.c.search(dn, "(objectClass=*)", ["objectSid"], L.BASE, 0)
                sid = L.sid_to_str(r[0].bytes("objectSid")) if r and r[0].bytes("objectSid") else ""
            except L.LDAPError:
                pass
        self.names[dn] = sid
        return sid

    # -- inventory -----------------------------------------------------------------------------------------------
    def inventory(self) -> None:
        try:
            self.maq = int(self.c.search(self.d.base, "(objectClass=domainDNS)", ["ms-DS-MachineAccountQuota"], L.BASE, 0)[0]
                           .get("ms-DS-MachineAccountQuota") or 0)
        except (L.LDAPError, IndexError, ValueError):
            self.maq = None
        self.dcs = self.c.search(self.d.base, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=%d))" % UAC_SERVER_TRUST,
                                 ["name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "userAccountControl",
                                  "primaryGroupID", "managedBy", "msDS-RevealOnDemandGroup", "msDS-NeverRevealGroup",
                                  "msDS-RevealedList", "objectSid"])
        self.dcs += self.c.search(self.d.base, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=%d))"
                                  % UAC_PARTIAL_SECRETS, ["name", "dNSHostName", "operatingSystem", "operatingSystemVersion",
                                                          "userAccountControl", "primaryGroupID", "managedBy", "msDS-RevealOnDemandGroup",
                                                          "msDS-NeverRevealGroup", "msDS-RevealedList", "objectSid"])
        seen, uniq = set(), []
        for e in self.dcs:
            if e.dn.lower() not in seen:
                seen.add(e.dn.lower())
                uniq.append(e)
        self.dcs = uniq
        eol, soon = [], []
        for e in self.dcs:
            rodc = bool(e.int("userAccountControl") & UAC_PARTIAL_SECRETS)
            osn, osv = e.get("operatingSystem"), e.get("operatingSystemVersion")
            status, note = "unknown", ""
            m = re.match(r"(\d+)\.(\d+)\s*\((\d+)\)", osv or "")
            if m and "windows" in (osn or "windows").lower():
                v = winver.evaluate(int(m.group(1)), int(m.group(2)), int(m.group(3)), "server")
                status, note = v.status, v.os
                if v.status == "end-of-life":
                    eol.append("%s (%s %s)" % (e.get("dNSHostName") or e.get("name"), osn, osv))
                elif v.status == "ends-soon":
                    soon.append("%s (%s, support ends %s)" % (e.get("dNSHostName") or e.get("name"), osn, v.end))
            self.row("dc", e.get("dNSHostName") or e.get("name"), "%s %s%s" % (osn or "?", osv or "", " (RODC)" if rodc else ""),
                     status, os=osn, os_version=osv, rodc=rodc, ou=e.dn.split(",", 1)[1])
        if eol:
            self.find("dc-eol-os", "%d domain controller(s) run an end-of-life Windows" % len(eol), "high",
                      "No security updates for: %s. Every DC-side fix since (Kerberos PAC validation, Netlogon, certificate "
                      "mapping, LDAP) is missing, and one compromised DC is the whole domain." % ", ".join(eol),
                      "Replace these DCs with a supported Windows Server and demote the old ones.", {"dcs": eol})
        if soon:
            self.find("dc-eol-soon", "%d domain controller(s) leave support soon" % len(soon), "low",
                      "Plan the replacement: %s." % ", ".join(soon), "Schedule the upgrade before the end-of-support date.", {"dcs": soon})

    # -- topology ------------------------------------------------------------------------------------------------
    def topology(self) -> None:
        sites = "CN=Sites," + self.d.config
        try:
            servers = self.c.search(sites, "(objectClass=server)", ["serverReference", "dNSHostName", "name"])
            ntds = {e.dn.split(",", 1)[1].lower() for e in self.c.search(sites, "(objectClass=nTDSDSA)", ["options"])}
        except L.LDAPError as e:
            core.debug("topology: %s" % e)
            return
        dc_dns = {e.dn.lower() for e in self.dcs}
        ref_dcs = set()
        orphan, leftover = [], []
        for s in servers:
            ref = s.get("serverReference").lower()
            if s.dn.lower() in ntds:
                if ref in dc_dns:
                    ref_dcs.add(ref)
                else:
                    orphan.append("%s (%s)" % (s.get("dNSHostName") or s.get("name"), s.dn.split(",")[2][3:]))
            elif not ref or ref not in dc_dns:
                leftover.append(s.get("dNSHostName") or s.get("name"))
        if orphan:
            self.find("dc-orphan-ntds", "Replication objects (NTDS Settings) without a matching domain controller", "high",
                      "%s carry an nTDSDSA object, so other DCs treat them as replication partners, but no enabled DC account "
                      "matches. Either a removed DC whose metadata was never cleaned up, or a rogue DC registered to push "
                      "changes (DCShadow)." % ", ".join(orphan),
                      "Confirm with the AD team; clean up the metadata (ntdsutil / Active Directory Sites and Services) if the DC "
                      "is gone, investigate if nobody knows it.", {"servers": orphan})
        if leftover:
            self.find("dc-stale-server-objects", "%d server object(s) in Sites without NTDS Settings" % len(leftover), "low",
                      "Leftovers of demoted DCs: %s." % ", ".join(leftover[:30]), "Delete the empty server objects.",
                      {"servers": leftover})
        fake = [e for e in self.dcs if not e.int("userAccountControl") & UAC_PARTIAL_SECRETS and e.dn.lower() not in ref_dcs and servers]
        self.fake = {e.dn.lower() for e in fake}
        for r in self.rows:
            if r["kind"] == "dc" and any(r["name"] in (e.get("dNSHostName"), e.get("name")) for e in fake):
                r["status"] = "not a DC (no NTDS Settings)"
        if fake:
            names = ["%s (primary group %s)" % (e.get("name"), e.get("primaryGroupID")) for e in fake]
            self.find("dc-fake-dc-account", "%d computer account(s) flagged as DC that are not domain controllers" % len(fake), "high",
                      "%s have SERVER_TRUST_ACCOUNT (and with it the Domain Controllers primary group, which holds the replication "
                      "rights) but no NTDS Settings object: they can DCSync while not being DCs. Setting this flag on a "
                      "computer the attacker controls is a known persistence trick." % ", ".join(names),
                      "Verify each one; reset userAccountControl to a workstation / server account (4096) if it is not a DC.",
                      {"accounts": [e.get("name") for e in fake]})
        outside = [e.get("name") for e in self.dcs if "ou=domain controllers," not in e.dn.lower() and e.dn.lower() not in self.fake]
        if outside:
            self.find("dc-outside-dc-ou", "%d domain controller(s) outside the Domain Controllers OU" % len(outside), "low",
                      "%s do not receive the policies linked to OU=Domain Controllers (the Default Domain Controllers Policy "
                      "with its user rights and audit settings)." % ", ".join(outside),
                      "Move them back to OU=Domain Controllers.", {"dcs": outside})

    # -- RODC ----------------------------------------------------------------------------------------------------
    def rodc(self) -> None:
        for e in self.dcs:
            if not e.int("userAccountControl") & UAC_PARTIAL_SECRETS:
                continue
            name = e.get("name")
            allowed = [(dn, self.sid_of_dn(dn)) for dn in e.all("msDS-RevealOnDemandGroup")]
            denied = {self.sid_of_dn(dn) for dn in e.all("msDS-NeverRevealGroup")}
            revealed = []
            for v in e.all("msDS-RevealedList"):
                dn = v.split(":", 3)[-1] if v.startswith("B:") else v
                revealed.append((dn, self.sid_of_dn(dn)))
            self.row("rodc", name, "allowed: %s; denied: %d group(s); cached: %d" % (
                ", ".join(self.name(s) or dn for dn, s in allowed) or "-", len(denied), len(revealed)), "",
                managed_by=e.get("managedBy"))
            bad = [self.name(s) for _, s in allowed if s and (SD.is_privileged(s, self.d.sid) or SD.is_broad(s) or
                                                              s.endswith(("-513", "-515")))]
            if bad:
                self.find("rodc-allowed-privileged", "RODC %s may cache credentials of %s" % (name, ", ".join(bad)), "high",
                          "The Allowed RODC Password Replication list contains privileged or very broad groups. Whoever "
                          "compromises the RODC (often in a branch office, with a local admin from managedBy) extracts their "
                          "password hashes.", "Keep only branch users and computers in the allowed list.", {"rodc": name, "groups": bad})
            cached = [self.name(s) or dn.split(",")[0][3:] for dn, s in revealed if s and SD.is_privileged(s, self.d.sid)]
            if cached:
                self.find("rodc-cached-privileged", "RODC %s holds credentials of privileged accounts" % name, "high",
                          "msDS-RevealedList shows these secrets on the RODC: %s." % ", ".join(cached),
                          "Reset those passwords and fix the password replication policy.", {"rodc": name, "accounts": cached})
            missing = [n for s, n in RODC_DENY_DEFAULT.items() if self.d.sid_of(s) not in denied]
            if missing:
                self.find("rodc-deny-list-weakened", "RODC %s denied list misses default groups" % name, "medium",
                          "The Denied RODC Password Replication list no longer contains: %s. Their members can be cached if "
                          "they are also allowed." % ", ".join(missing),
                          "Restore the default denied groups.", {"rodc": name, "missing": missing})

    # -- noPac ---------------------------------------------------------------------------------------------------
    def nopac(self, addrs: list) -> None:
        user = self.args.user.split("\\")[-1].split("@")[0]
        key = bytes.fromhex(self.args.hashes.split(":")[-1]) if self.args.hashes else ntlm.nt_hash(self.args.password or "")
        vuln = []
        for addr, label in addrs:
            res = nopac_probe(addr, user, self.d.dns, key, self.args.timeout,
                              None if self.args.hashes else (self.args.password or ""),
                              bytes.fromhex(self.args.aes_key) if getattr(self.args, "aes_key", None) else None)
            self.row("nopac", label, res[1], res[0], address=addr)
            if res[0] == "vulnerable":
                vuln.append(label)
        if vuln:
            maq = self.maq or 0
            self.find("dc-nopac", "noPac: %d DC(s) issue TGTs without a PAC (CVE-2021-42278 / 42287)" % len(vuln),
                      "critical" if maq else "high",
                      "Asked for a TGT without PAC, %s returned a ticket clearly smaller than the normal one: the November 2021 "
                      "fixes (KB5008380 / KB5008602) are missing. With %s, any user can rename a machine account to a DC's name "
                      "and get a ticket as that DC (domain admin in one step)." % (
                          ", ".join(vuln), "MachineAccountQuota %d (any user creates the machine account)" % maq if maq else
                          "MachineAccountQuota 0, an attacker needs write access to one computer account"),
                      "Install the current cumulative update on every DC.", {"dcs": vuln, "machine_account_quota": maq}, 88)

    # -- BadSuccessor --------------------------------------------------------------------------------------------
    def bad_successor(self) -> None:
        dc25 = [e.get("name") for e in self.dcs if re.search(r"\((2[6-9]\d{3}|[3-9]\d{4})\)", e.get("operatingSystemVersion") or "")
                or "2025" in (e.get("operatingSystem") or "")]
        if not dc25:
            return
        try:
            ous = self.c.search(self.d.base, "(|(objectClass=organizationalUnit)(objectClass=container))", ["nTSecurityDescriptor"],
                                sd_flags=0x5)
        except L.LDAPError as e:
            core.debug("ous: %s" % e)
            return
        hits = {}
        for o in ous:
            raw = o.bytes("nTSecurityDescriptor")
            if not raw:
                continue
            try:
                sd = SD.parse(raw)
            except ValueError:
                continue
            who = set()
            if sd.owner and not self.trusted(sd.owner):
                who.add((sd.owner, "owner"))
            for a in sd.dacl or []:
                if not a.allow or self.trusted(a.sid) or a.inherit_only:
                    continue
                if a.mask & (SD.GENERIC_ALL | SD.WRITE_DAC | SD.WRITE_OWNER):
                    who.add((a.sid, "full control" if a.mask & SD.GENERIC_ALL else "WriteDACL/WriteOwner"))
                elif a.mask & SD.CREATE_CHILD and a.object_type in ("", DMSA_CLASS):
                    who.add((a.sid, "create dMSA" if a.object_type else "create any child"))
            for sid, how in who:
                hits.setdefault(o.dn, []).append("%s (%s)" % (self.name(sid), how))
        if hits:
            ev = {dn: v for dn, v in list(hits.items())[:50]}
            self.find("dc-badsuccessor", "BadSuccessor: %d OU / container(s) where non-admins can create a dMSA" % len(hits), "high",
                      "With a Windows Server 2025 DC (%s), anyone who can create a delegated managed service account in an OU "
                      "can point its msDS-ManagedAccountPrecededByLink at any account (Domain Admins included) and receive its "
                      "privileges and keys. The August 2025 update (CVE-2025-53779) blocks the escalation; without it this is "
                      "domain compromise. Examples: %s." % (", ".join(dc25), "; ".join("%s: %s" % (dn, ", ".join(v)) for dn, v in
                                                                                       list(hits.items())[:5])),
                      "Install the August 2025 or later update on the 2025 DCs and remove CreateChild / full control on OUs from "
                      "non-admin principals.", ev)

    def trusted(self, sid: str) -> bool:
        return SD.is_privileged(sid, self.d.sid) or sid in SERVICE_SIDS or sid.startswith("S-1-5-80-") or sid == "S-1-5-10"

    # -- policy --------------------------------------------------------------------------------------------------
    def policy(self) -> None:
        pols = gpo.read_policies(self.host, self.args)
        if pols is None:
            self.row("policy", "SYSVOL", "unreadable — policy checks skipped", "error")
            return
        links: dict = {}
        try:
            for e in self.c.search(self.d.base, "(gPLink=*)", ["gPLink"]):
                for guid, opt in gpo.parse_gplink(e.get("gPLink")):
                    if not opt & 1:
                        links.setdefault(guid, []).append(e.dn)
        except L.LDAPError as e:
            core.debug("gplink: %s" % e)
        try:
            for e in self.c.search("CN=Policies,CN=System," + self.d.base, "(objectClass=groupPolicyContainer)", ["cn", "displayName"],
                                   L.ONELEVEL):
                for p in pols:
                    if p.guid == e.get("cn").upper() and e.get("displayName"):
                        p.name = e.get("displayName")
        except L.LDAPError as e:
            core.debug("gpo names: %s" % e)
        dc_ou = "ou=domain controllers," + self.d.base.lower()
        by_guid = {p.guid: p for p in pols}
        ou_gpos = [by_guid[g] for g, dns in links.items() if g in by_guid and any(dn.lower() == dc_ou for dn in dns)]
        dom_gpos = [by_guid[g] for g, dns in links.items() if g in by_guid and any(dn.lower() == self.d.base.lower() for dn in dns)]
        dc_gpos = ou_gpos + [p for p in dom_gpos if p not in ou_gpos]   # OU links win over the domain link
        self.row("policy", "GPOs applying to the DCs", ", ".join(p.name or p.guid for p in dc_gpos) or "(none found)", "info")
        for key, val, check, sev, bad, title, why, fix in SETTINGS:
            for p in dc_gpos:
                v = p.setting(key, val)
                if v is None:
                    continue
                self.row("policy", val, str(v), "weak" if bad(v) else "ok", gpo=p.name or p.guid)
                if bad(v):
                    s = sev
                    if check == "dc-zerologon-allowlist" and re.search(r";;;(WD|AU|DC|DU|BU|AN)\)", str(v), re.I):
                        s = "critical"
                    self.find(check, title, s, "Set in '%s', which applies to the domain controllers: %s. Value: %s." % (
                        p.name or p.guid, why, v), fix, {"gpo": p.name or p.guid, "value": str(v)}, 445)
                break   # first GPO that sets it wins (OU-linked before domain-linked)
        weak = []
        for p in pols:
            v = p.setting(*LMCOMPAT)
            if isinstance(v, int) and v <= 2 and p.guid in links:
                weak.append("%s (level %d, linked at %s)" % (p.name or p.guid, v, "; ".join(links[p.guid][:3])))
                self.row("policy", "LmCompatibilityLevel", str(v), "weak", gpo=p.name or p.guid)
        if weak:
            self.find("dc-ntlmv1-policy", "Group Policy allows LM / NTLMv1 authentication", "high",
                      "LmCompatibilityLevel 2 or lower makes machines answer with NTLMv1 (or LM): a captured or coerced NTLMv1 "
                      "response cracks to the NT hash of the account, a DC's machine account included. GPOs: %s." % "; ".join(weak),
                      "Set 'Network security: LAN Manager authentication level' to 5 (NTLMv2 only, refuse LM & NTLM) after "
                      "auditing NTLMv1 use (event 4624, Package Name NTLM V1).", {"gpos": weak}, 445)
        for p in dc_gpos:
            sa = p.secedit.get("system access", {})
            if sa.get("lsaanonymousnamelookup") == "1":
                self.row("policy", "LSAAnonymousNameLookup", "1", "weak", gpo=p.name or p.guid)
                self.find("dc-anonymous-sid-lookup", "Anonymous SID / name translation allowed on the DCs", "medium",
                          "'Network access: Allow anonymous SID/Name translation' is enabled in '%s': null sessions can turn RIDs "
                          "into account names (RID cycling) and list every user." % (p.name or p.guid),
                          "Disable the setting.", {"gpo": p.name or p.guid}, 445)
                break
        self.user_rights(dc_gpos)

    def user_rights(self, dc_gpos) -> None:
        seen = set()
        for p in dc_gpos:
            for right, val in p.secedit.get("privilege rights", {}).items():
                if right not in RIGHTS or right in seen:
                    continue
                seen.add(right)   # the first GPO (highest precedence) that sets the right decides it
                holders = [x.strip() for x in val.split(",") if x.strip()]
                bad = []
                for h in holders:
                    sid = h[1:] if h.startswith("*") else self.resolve_name(h)
                    if sid and self.trusted(sid):
                        continue
                    if not sid and h.lower().split("\\")[-1] in ("administrators", "domain admins", "enterprise admins",
                                                                  "backup operators", "server operators", "local service",
                                                                  "network service", "service", "enterprise domain controllers"):
                        continue
                    bad.append(self.name(sid) if sid else h)
                sev, what = RIGHTS[right]
                self.row("right", right_name(right), ", ".join(self.name(h[1:]) if h.startswith("*") else h for h in holders),
                         "weak" if bad else "ok", gpo=p.name or p.guid)
                if bad:
                    self.find("dc-user-right-" + right.replace("privilege", "").replace("right", "").replace("se", "", 1),
                              "%s granted to non-admins on the DCs" % right_name(right), sev,
                              "In '%s' (applies to the DCs) %s holds %s: whoever controls it %s, which on a DC means the "
                              "domain." % (p.name or p.guid, ", ".join(bad), right_name(right), what),
                              "Grant this right on DCs only to the default administrative groups.",
                              {"gpo": p.name or p.guid, "holders": bad}, 445)

    def resolve_name(self, name: str) -> str:
        n = name.split("\\")[-1]
        try:
            r = self.c.search(self.d.base, "(sAMAccountName=%s)" % L.escape(n), ["objectSid"], page_size=0)
            return L.sid_to_str(r[0].bytes("objectSid")) if r and r[0].bytes("objectSid") else ""
        except (L.LDAPError, AttributeError):
            return ""


def right_name(r: str) -> str:
    return {"seenabledelegationprivilege": "SeEnableDelegationPrivilege", "setcbprivilege": "SeTcbPrivilege",
            "secreatetokenprivilege": "SeCreateTokenPrivilege", "sedebugprivilege": "SeDebugPrivilege",
            "seloaddriverprivilege": "SeLoadDriverPrivilege", "setakeownershipprivilege": "SeTakeOwnershipPrivilege",
            "sebackupprivilege": "SeBackupPrivilege", "serestoreprivilege": "SeRestorePrivilege",
            "sesyncagentprivilege": "SeSyncAgentPrivilege", "seassignprimarytokenprivilege": "SeAssignPrimaryTokenPrivilege",
            "seimpersonateprivilege": "SeImpersonatePrivilege", "seinteractivelogonright": "SeInteractiveLogonRight",
            "seremoteinteractivelogonright": "SeRemoteInteractiveLogonRight"}.get(r, r)


def preauth_key(host: str, user: str, realm: str, nt_key: bytes, timeout: float, password=None, aes_key=None):
    """(etype, PA-DATA builder) for the audit account: AES256 / AES128 when the KDC offers it and a password (salt from
    PA-ETYPE-INFO2) or --aes-key is given, otherwise RC4 with the NT hash."""
    offered, salts = [], []
    try:
        r = krb.parse(krb.exchange(host, krb.as_req(user, realm, etypes=(18, 17, 23)), timeout))
        offered, salts = r.etypes, r.salts
    except (OSError, ValueError, struct.error):
        pass
    if aes_key:
        et = 18 if len(aes_key) == 32 else 17
        return et, (lambda: krb.pa_enc_timestamp_aes(aes_key, et))
    if password is not None:
        for et in (18, 17):
            if et in offered:
                salt = salts[offered.index(et)] or (realm.upper() + user)
                k = krb.aes_string_to_key(password, salt, et)
                return et, (lambda k=k, et=et: krb.pa_enc_timestamp_aes(k, et))
    return 23, (lambda: krb.pa_enc_timestamp(nt_key))


def nopac_probe(host: str, user: str, realm: str, key: bytes, timeout: float, password=None, aes_key=None) -> tuple[str, str]:
    """Two AS-REQs for the audit account (AES pre-auth when possible, else RC4): one asking for a PAC, one for none.
    -> ('vulnerable' | 'patched' | 'inconclusive', detail)"""
    sizes = {}
    et, pa = preauth_key(host, user, realm, key, timeout, password, aes_key)
    for pac in (True, False):
        try:
            r = krb.parse(krb.exchange(host, krb.as_req(user, realm, etypes=(et,), pac=pac, extra_padata=[pa()]), timeout))
        except (OSError, ValueError, struct.error) as e:
            return "inconclusive", "KDC: %s" % e
        if r.kind != "as-rep":
            why = {14: "RC4 refused for the audit account (AES only: give the password or --aes-key)" if et == 23 else
                   "%s refused for the audit account" % krb.ETYPES.get(et, et),
                   24: "pre-authentication failed (wrong password / hash)",
                   18: "audit account disabled or locked"}.get(r.code, r.name)
            return "inconclusive", why
        sizes[pac] = r.ticket_len
    diff = sizes[True] - sizes[False]
    if sizes[False] and diff > 200:
        return "vulnerable", "TGT %d bytes with PAC, %d bytes without (%s)" % (sizes[True], sizes[False], krb.ETYPES.get(et, et))
    return "patched", "TGT %d bytes with PAC, %d bytes when asked for none (PAC always included; %s)" % (
        sizes[True], sizes[False], krb.ETYPES.get(et, et))


def resolve(dc: str, name: str, timeout: float) -> str:
    """A record through the DC's own DNS first (the tester's resolver often does not know the AD zone), then the system."""
    m = dns.resolve(dc, name, timeout=min(timeout, 3.0))
    for rr in (m.answers if m else []):
        if rr.type == dns.A:
            return str(rr.data)
    try:
        return socket.getaddrinfo(name, 88, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except (OSError, IndexError):
        return ""


def dc_addresses(a: Audit, given: list) -> list:
    out = [(h, h) for h in given]
    if a.args.no_discover:
        return out
    for e in a.dcs:
        fqdn = e.get("dNSHostName")
        if not fqdn or e.int("userAccountControl") & UAC_DISABLED or e.dn.lower() in a.fake:
            continue
        if fqdn.lower() == (a.d.dc_name or "").lower():
            ip = a.host     # the DC we are bound to: its address is known, whatever DNS says
        else:
            ip = resolve(a.host, fqdn, a.args.timeout)
            if not ip:
                continue
        out = [(h, fqdn if h == ip else lbl) for h, lbl in out]
        if ip not in [h for h, _ in out]:
            out.append((ip, fqdn))
    return out[:a.args.max_dcs]


def audit(host: str, args, given=()):
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    a = Audit(host, c, d, args)
    try:
        a.inventory()
        a.topology()
        a.rodc()
        a.bad_successor()
        if not args.no_sysvol:
            a.policy()
        if not args.no_kerberos:
            a.nopac(dc_addresses(a, list(given) or [host]))
    except (L.LDAPError, socket.error) as e:
        core.debug("%s: %s" % (host, e))
    finally:
        c.close()
    return a.rows, a.findings


async def run(args) -> int:
    if not args.user:
        core.info("dcvulncheck: an account is needed (-u / -p or -H)", False)
        return 2
    targets = core.build_targets(args, services=("ldap", "kerberos", "smb"), ports=(389, 88, 445))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("dcvulncheck", __version__, targets=len(hosts))
    res = await core.run_all(hosts[:1], functools.partial(audit, args=args, given=hosts), 1, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not any(res):
        core.info("dcvulncheck: could not bind to LDAP on %s — use --debug" % hosts[0], False)
        return 1
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("kind", "KIND"), ("name", "NAME"), ("detail", "DETAIL"), ("status", "STATUS")]


def parser():
    p = core.base_parser("dcvulncheck", "Domain controller weaknesses: noPac, BadSuccessor, end-of-life DCs, RODC credential caching, "
                         "fake / leftover DCs, and the DC security policy (ZeroLogon exemptions, NTLMv1, anonymous access, "
                         "user rights) from SYSVOL.", __version__,
                         epilog="examples:\n  dcvulncheck 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                "  dcvulncheck 10.0.0.10 10.0.0.11 -u alice -H <NT hash> -d CORP --no-discover")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--no-kerberos", action="store_true", help="skip the noPac check (two AS-REQs per DC for the audit account)")
    g.add_argument("--no-sysvol", action="store_true", help="skip the policy checks (GPO files on SYSVOL over SMB)")
    g.add_argument("--no-discover", action="store_true", help="test noPac only on the hosts given, not on every DC found in LDAP")
    g.add_argument("--aes-key", help="AES256 / AES128 key of the audit account (hex) for noPac when only a hash is given and "
                   "the account is AES-only")
    g.add_argument("--max-dcs", type=int, default=30, help="most DCs probed for noPac (default %(default)s)")
    p.set_defaults(timeout=15.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
