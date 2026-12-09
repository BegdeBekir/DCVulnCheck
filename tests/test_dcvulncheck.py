import argparse

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from dcvulncheck import _gpo as gpo
from dcvulncheck import _krb as krb
from dcvulncheck import _sd as SD
from dcvulncheck import cli

BASE = "DC=corp,DC=local"
CONFIG = "CN=Configuration," + BASE
SITE = "CN=Servers,CN=Default-First-Site-Name,CN=Sites," + CONFIG
DOM = "S-1-5-21-1-2-3"
DCOU = "OU=Domain Controllers," + BASE


def dc(name, os="Windows Server 2022 Standard", ver="10.0 (20348)", uac=0x82000, ou=DCOU, **kw):
    return FakeEntry("CN=%s,%s" % (name, ou), objectClass=["top", "user", "computer"], name=name, sAMAccountName=name + "$",
                     dNSHostName=name.lower() + ".corp.local", operatingSystem=os, operatingSystemVersion=ver, userAccountControl=uac,
                     primaryGroupID=516 if uac & 0x2000 else 521, objectSid=sid_bytes(DOM + "-%d" % (1000 + len(name))), **kw)


def server(name, ref, ntds=True):
    out = [FakeEntry("CN=%s,%s" % (name, SITE), objectClass=["top", "server"], name=name, serverReference=ref,
                     dNSHostName=name.lower() + ".corp.local")]
    if ntds:
        out.append(FakeEntry("CN=NTDS Settings,CN=%s,%s" % (name, SITE), objectClass=["top", "applicationSettings", "nTDSDSA"], options=1))
    return out


def group(name, sid, parent="CN=Users," + BASE):
    return FakeEntry("CN=%s,%s" % (name, parent), objectClass=["top", "group"], sAMAccountName=name, objectSid=sid_bytes(sid))


def directory(extra=(), maq=10, dcs=None):
    dcs = dcs if dcs is not None else [dc("DC1")]
    entries = [FakeEntry(BASE, objectClass=["top", "domain", "domainDNS"], objectSid=sid_bytes(DOM), **{"ms-DS-MachineAccountQuota": maq}),
               FakeEntry(DCOU, objectClass=["top", "organizationalUnit"])]
    for d in dcs:
        entries.append(d)
        if not d.int("userAccountControl") & 0x04000000:
            entries += server(d.get("name"), d.dn)
    return FakeDirectory(entries + list(extra))


def run(monkeypatch, d, pols=None, probe=None, **kw):
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    monkeypatch.setattr(cli.gpo, "read_policies", lambda host, args: pols)
    monkeypatch.setattr(cli, "nopac_probe", probe or (lambda *a: ("patched", "same size")))
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                           no_kerberos=False, no_sysvol=pols is None, no_discover=True, max_dcs=30)
    a.__dict__.update(kw)
    rows, findings = cli.audit("10.0.0.10", a)
    return rows, {f.check: f for f in findings}


# -- core helpers ------------------------------------------------------------------------------------------------

def test_gpttmpl_parse_utf16_and_values():
    text = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nLSAAnonymousNameLookup = 1\r\n[Registry Values]\r\n" \
           "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,1\r\n" \
           "MACHINE\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters\\VulnerableChannelAllowList=1,\"O:SYG:SYD:(A;;RC;;;WD)\"\r\n"
    s = gpo.parse_gpttmpl(b"\xff\xfe" + text.encode("utf-16-le"))
    assert s["system access"]["lsaanonymousnamelookup"] == "1"
    p = gpo.Policy("{X}", secedit=s)
    assert p.setting("System\\CurrentControlSet\\Control\\Lsa", "LmCompatibilityLevel") == 1
    assert p.setting("System\\CurrentControlSet\\Services\\Netlogon\\Parameters", "VulnerableChannelAllowList") == "O:SYG:SYD:(A;;RC;;;WD)"
    assert p.setting("System\\CurrentControlSet\\Control\\Lsa", "NoLMHash") is None
    assert gpo.secedit_value("7,a,b") == ["a", "b"] and gpo.secedit_value("4,0x10") == 16


def test_setting_falls_back_to_registry_pol_and_prefs():
    p = gpo.Policy("{X}", machine=[gpo.PolEntry("System\\CurrentControlSet\\Control\\Lsa", "NoLMHash", 4, 0)])
    assert p.setting("System\\CurrentControlSet\\Control\\Lsa", "NoLMHash") == 0
    pref = gpo.PrefEntry("machine", "HKEY_LOCAL_MACHINE", "System\\CurrentControlSet\\Control\\Lsa", "LmCompatibilityLevel",
                         "REG_DWORD", "00000002", "U")
    assert gpo.Policy("{Y}", prefs=[pref]).setting("System\\CurrentControlSet\\Control\\Lsa", "LmCompatibilityLevel") == 2
    pref.action = "D"
    assert gpo.Policy("{Y}", prefs=[pref]).setting("System\\CurrentControlSet\\Control\\Lsa", "LmCompatibilityLevel") is None


def test_as_req_pac_false_encodes_include_pac_false():
    assert b"\x30\x05\xa0\x03\x01\x01\x00" in krb.as_req("a", "corp.local", pac=False)
    assert b"\x30\x05\xa0\x03\x01\x01\xff" in krb.as_req("a", "corp.local", pac=True)
    assert b"\xa1\x04\x02\x02\x00\x80" not in krb.as_req("a", "corp.local", pac=None)


# -- noPac -------------------------------------------------------------------------------------------------------

def fake_kdc(monkeypatch, with_pac, without_pac, code=None):
    def parse(data):
        if code:
            return krb.Reply("error", code, "E")
        return krb.Reply("as-rep", ticket_len=with_pac if parse.n == 0 else without_pac)
    parse.n = 0

    def exchange(host, msg, timeout):
        parse.n = 0 if b"\x01\x01\xff" in msg else 1
        return b""
    monkeypatch.setattr(cli.krb, "exchange", exchange)
    monkeypatch.setattr(cli.krb, "parse", parse)


def test_nopac_probe_vulnerable(monkeypatch):
    fake_kdc(monkeypatch, 1250, 420)
    assert cli.nopac_probe("dc", "alice", "corp.local", b"k" * 16, 1)[0] == "vulnerable"


def test_nopac_probe_patched(monkeypatch):
    fake_kdc(monkeypatch, 1250, 1250)
    assert cli.nopac_probe("dc", "alice", "corp.local", b"k" * 16, 1)[0] == "patched"


def test_nopac_probe_aes_only(monkeypatch):
    fake_kdc(monkeypatch, 0, 0, code=14)
    st, why = cli.nopac_probe("dc", "alice", "corp.local", b"k" * 16, 1)
    assert st == "inconclusive" and "AES" in why


def test_nopac_finding_critical_with_maq(monkeypatch):
    _, by = run(monkeypatch, directory(maq=10), probe=lambda *a: ("vulnerable", "small"))
    assert by["dc-nopac"].severity == "critical" and by["dc-nopac"].port == 88
    _, by = run(monkeypatch, directory(maq=0), probe=lambda *a: ("vulnerable", "small"))
    assert by["dc-nopac"].severity == "high"


def test_nopac_uses_hash(monkeypatch):
    seen = []
    run(monkeypatch, directory(), probe=lambda host, user, realm, key, t, pw=None, aes=None: seen.append((user, key, pw)) or ("patched", ""),
        user="CORP\\alice", hashes="aad3b435b51404eeaad3b435b51404ee:" + "11" * 16)
    assert seen == [("alice", b"\x11" * 16, None)]


def test_no_kerberos(monkeypatch):
    rows, _ = run(monkeypatch, directory(), probe=lambda *a: 1 / 0, no_kerberos=True)
    assert not [r for r in rows if r["kind"] == "nopac"]


# -- inventory / topology ----------------------------------------------------------------------------------------

def test_clean_domain(monkeypatch):
    rows, by = run(monkeypatch, directory())
    assert not by
    assert [r["status"] for r in rows if r["kind"] == "dc"] == ["supported"]


def test_eol_dc(monkeypatch):
    _, by = run(monkeypatch, directory(dcs=[dc("DC1"), dc("OLD", "Windows Server 2012 R2 Standard", "6.3 (9600)")]))
    assert by["dc-eol-os"].severity == "high" and "old.corp.local" in by["dc-eol-os"].detail


def test_orphan_ntds_and_stale_server(monkeypatch):
    extra = server("GHOST", "CN=GHOST,CN=Computers," + BASE) + server("GONE", "", ntds=False)
    _, by = run(monkeypatch, directory(extra))
    assert by["dc-orphan-ntds"].severity == "high" and "ghost" in by["dc-orphan-ntds"].detail
    assert by["dc-stale-server-objects"].evidence["servers"] == ["gone.corp.local"]


def test_fake_dc_account(monkeypatch):
    fake = dc("FAKE", uac=0x2000, ou="CN=Computers," + BASE)
    d = directory()
    d.entries.append(fake)
    rows, by = run(monkeypatch, d)
    assert by["dc-fake-dc-account"].evidence["accounts"] == ["FAKE"]
    assert "dc-outside-dc-ou" not in by
    assert [r["status"] for r in rows if r["name"] == "fake.corp.local"] == ["not a DC (no NTDS Settings)"]


def test_dc_outside_ou(monkeypatch):
    _, by = run(monkeypatch, directory(dcs=[dc("DC1"), dc("DC2", ou="CN=Computers," + BASE)]))
    assert by["dc-outside-dc-ou"].evidence["dcs"] == ["DC2"]


# -- RODC --------------------------------------------------------------------------------------------------------

def test_rodc_checks(monkeypatch):
    da = group("Domain Admins", DOM + "-512")
    allowed = group("Allowed RODC Password Replication Group", DOM + "-571")
    denied = [group("Denied RODC Password Replication Group", DOM + "-572"),
              group("Administrators", "S-1-5-32-544", "CN=Builtin," + BASE)]
    admin = FakeEntry("CN=admin,CN=Users," + BASE, objectClass=["top", "user"], sAMAccountName="admin", objectSid=sid_bytes(DOM + "-500"))
    rodc = dc("BRANCH", uac=0x04001000, **{"msDS-RevealOnDemandGroup": [allowed.dn, da.dn],
                                            "msDS-NeverRevealGroup": [g.dn for g in denied],
                                            "msDS-RevealedList": ["B:8:00000000:" + admin.dn]})
    d = directory([da, allowed, admin] + denied, dcs=[dc("DC1"), rodc])
    rows, by = run(monkeypatch, d)
    assert "Domain Admins" in by["rodc-allowed-privileged"].evidence["groups"]
    assert by["rodc-cached-privileged"].severity == "high"
    assert set(by["rodc-deny-list-weakened"].evidence["missing"]) == {"Account Operators", "Server Operators", "Backup Operators"}
    assert [r for r in rows if r["kind"] == "rodc"]


# -- BadSuccessor ------------------------------------------------------------------------------------------------

def ou(name, owner, aces):
    return FakeEntry("OU=%s,%s" % (name, BASE), objectClass=["top", "organizationalUnit"],
                     nTSecurityDescriptor=SD.build(owner, aces))


def test_badsuccessor(monkeypatch):
    helpdesk = DOM + "-1107"
    ous = [ou("Staff", DOM + "-512", [SD.Ace(5, 0, SD.CREATE_CHILD, helpdesk, cli.DMSA_CLASS),
                                      SD.Ace(0, 0, SD.GENERIC_ALL, "S-1-5-32-544")]),
           ou("Labs", helpdesk, []),
           ou("Clean", DOM + "-512", [SD.Ace(5, 0, SD.CREATE_CHILD, helpdesk, "bf967a86-0de6-11d0-a285-00aa003049e2")])]
    d = directory(ous, dcs=[dc("DC1"), dc("DC25", "Windows Server 2025 Datacenter", "10.0 (26100)")])
    _, by = run(monkeypatch, d)
    f = by["dc-badsuccessor"]
    assert set(f.evidence) == {"OU=Staff," + BASE, "OU=Labs," + BASE}
    assert "create dMSA" in f.evidence["OU=Staff," + BASE][0] and "owner" in f.evidence["OU=Labs," + BASE][0]


def test_badsuccessor_needs_2025_dc(monkeypatch):
    d = directory([ou("Labs", DOM + "-1107", [])])
    _, by = run(monkeypatch, d)
    assert "dc-badsuccessor" not in by


# -- policy ------------------------------------------------------------------------------------------------------

def policy(guid, name, secedit=None, machine=()):
    return gpo.Policy(guid, name, machine=list(machine), secedit=secedit or {})


def linked(entries, guid, dn):
    for e in entries:
        if e.dn == dn:
            e.attrs["gplink"] = [("[LDAP://cn=%s,cn=policies,cn=system,%s;0]" % (guid, BASE)).encode()]


def test_policy_checks(monkeypatch):
    ddcp, ddp, other = "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "{31B2F340-016D-11D2-945F-00C04FB984F9}", "{11111111-2222-3333-4444-555555555555}"
    lsa = "machine\\system\\currentcontrolset\\control\\lsa\\"
    nl = "machine\\system\\currentcontrolset\\services\\netlogon\\parameters\\"
    pols = [policy(ddcp, "Default Domain Controllers Policy", {
                "registry values": {nl + "vulnerablechannelallowlist": '1,"O:SYG:SYD:(A;;RC;;;AU)"', lsa + "nolmhash": "4,0",
                                    nl + "fullsecurechannelprotection": "4,1"},
                "system access": {"lsaanonymousnamelookup": "1"},
                "privilege rights": {"seenabledelegationprivilege": "*S-1-5-32-544,*%s-513" % DOM,
                                     "sebackupprivilege": "*S-1-5-32-544,*S-1-5-32-551",
                                     "seimpersonateprivilege": "*S-1-5-32-544,*S-1-5-6,*S-1-5-19,*S-1-5-20"}}),
            policy(ddp, "Default Domain Policy", {"registry values": {lsa + "nolmhash": "4,1"}}),
            policy(other, "Legacy NAS", {"registry values": {lsa + "lmcompatibilitylevel": "4,1"}})]
    d = directory()
    d.entries += [FakeEntry("CN=Policies,CN=System," + BASE, objectClass=["top", "container"])]
    linked(d.entries, ddcp, DCOU)
    linked(d.entries, ddp, BASE)
    ou_nas = FakeEntry("OU=NAS," + BASE, objectClass=["top", "organizationalUnit"])
    d.entries.append(ou_nas)
    linked(d.entries, other, ou_nas.dn)
    rows, by = run(monkeypatch, d, pols=pols)
    assert by["dc-zerologon-allowlist"].severity == "critical"
    assert by["dc-lm-hash-stored"].evidence["gpo"] == "Default Domain Controllers Policy"   # OU link wins over NoLMHash=1 at the domain
    assert "dc-zerologon-enforcement-off" not in by
    assert by["dc-anonymous-sid-lookup"].severity == "medium"
    assert "Legacy NAS" in by["dc-ntlmv1-policy"].detail
    assert by["dc-user-right-enabledelegation"].evidence["holders"] == ["Domain Users"]
    assert not [c for c in by if "backup" in c or "impersonate" in c]
    assert [r["status"] for r in rows if r["name"] == "GPOs applying to the DCs"] == ["info"]


def test_unlinked_gpo_ignored(monkeypatch):
    pols = [policy("{AAAAAAAA-0000-0000-0000-000000000000}", "Unlinked",
                   {"registry values": {"machine\\system\\currentcontrolset\\control\\lsa\\lmcompatibilitylevel": "4,0"}})]
    _, by = run(monkeypatch, directory(), pols=pols)
    assert not by


def test_sysvol_unreadable(monkeypatch):
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: directory())
    monkeypatch.setattr(cli.gpo, "read_policies", lambda host, args: None)
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                           no_kerberos=True, no_sysvol=False, no_discover=True, max_dcs=30)
    rows, _ = cli.audit("10.0.0.10", a)
    assert [r["status"] for r in rows if r["kind"] == "policy"] == ["error"]


def test_needs_account():
    assert cli.main(["10.0.0.10"]) == 2
