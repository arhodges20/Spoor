import re

import pytest

from spoor.generator import CampaignSettings, generate
from spoor.library import (
    DENYLIST_RE,
    PHASES,
    LibraryError,
    check_command_safety,
    load_library,
    parse_technique,
)


@pytest.fixture(scope="module")
def lib():
    return load_library()


def test_bundled_library_loads_and_has_expected_size(lib):
    assert len(lib.attacks()) >= 30
    assert len(lib.noise()) >= 10


def test_every_phase_has_techniques(lib):
    for phase in PHASES:
        assert any(t.tactic == phase for t in lib.attacks()), phase


def test_modifying_techniques_have_cleanup(lib):
    for t in lib.all():
        if t.modifies_system:
            assert t.cleanup, t.id


def test_no_command_matches_denylist(lib):
    for t in lib.all():
        assert not DENYLIST_RE.search(t.command), t.id
        if t.cleanup:
            assert not DENYLIST_RE.search(t.cleanup), t.id


def test_urls_only_point_at_sink_or_invalid(lib):
    for t in lib.all():
        for text in filter(None, (t.command, t.cleanup)):
            for host in re.findall(r"https?://([^/\s'\"]+)", text):
                assert host.endswith(".invalid"), (t.id, host)


def test_rendered_plans_only_reach_sink_or_invalid(lib):
    """After placeholder filling, every URL is the sink and every DNS beacon is .invalid."""
    sink = "http://10.9.8.7:8000/sink"
    settings = CampaignSettings(allow_system_changes=True, noise=1.0, sink_url=sink)
    for seed in range(200):
        plan = generate(lib, settings, [{"id": 1}], seed=seed)
        for s in plan.steps:
            for url in re.findall(r"https?://[^\s'\"]+", s.command):
                assert url.startswith(sink + "/") or ".invalid" in url, (s.technique_id, url)
            if s.technique_id == "c2-dns-beacon":
                assert s.command.split()[-1].endswith(".invalid")


@pytest.mark.parametrize(
    "bad",
    [
        "procdump -ma lsass.exe out.dmp",
        "rundll32 C:\\windows\\system32\\comsvcs.dll MiniDump 1 x full",
        "reg save HKLM\\SAM sam.hive",
        "vssadmin delete shadows /all /quiet",
        "wevtutil cl Security",
        "Set-MpPreference -DisableRealtimeMonitoring $true",
        "Add-MpPreference -ExclusionPath C:\\",
        "format C: /q",
        "cipher /w:C:\\",
        "bcdedit /set recoveryenabled no",
        "Remove-Item C:\\Windows -Recurse",
        "Remove-Item -Recurse -Force C:\\Users",
    ],
)
def test_denylist_rejects_dangerous_commands(bad):
    assert check_command_safety("x", bad)


def test_denylist_allows_get_date_format():
    assert not check_command_safety("x", "Get-Date -Format yyyy")


def _raw(**over):
    raw = {
        "id": "test-tech",
        "name": "Test",
        "attack_id": "T1000",
        "tactic": "execution",
        "shell": "cmd",
        "command": "whoami",
        "loudness": 2,
        "weight": 1,
    }
    raw.update(over)
    return raw


def test_parse_rejects_missing_cleanup():
    with pytest.raises(LibraryError, match="cleanup"):
        parse_technique(_raw(modifies_system=True))


def test_parse_rejects_bad_tactic():
    with pytest.raises(LibraryError, match="tactic"):
        parse_technique(_raw(tactic="impact"))


def test_parse_rejects_internet_url():
    with pytest.raises(LibraryError, match="URL"):
        parse_technique(_raw(command="curl http://evil.example.com/x"))


def test_parse_allows_invalid_tld_url():
    parse_technique(_raw(command="curl http://beacon.c2.invalid/x"))


def test_parse_rejects_unknown_placeholder():
    with pytest.raises(LibraryError, match="placeholder"):
        parse_technique(_raw(command="echo @@password@@"))


def test_parse_rejects_double_quotes_in_powershell():
    with pytest.raises(LibraryError, match="double quotes"):
        parse_technique(_raw(shell="powershell", command='Write-Output "hi"'))


def test_duplicate_ids_rejected(tmp_path):
    (tmp_path / "a.yaml").write_text(
        "- {id: dup, name: a, attack_id: T1000, tactic: execution, shell: cmd, "
        "command: whoami, loudness: 1, weight: 1}\n"
        "- {id: dup, name: b, attack_id: T1000, tactic: execution, shell: cmd, "
        "command: whoami, loudness: 1, weight: 1}\n"
    )
    with pytest.raises(LibraryError, match="duplicate"):
        load_library(tmp_path)


def test_techniques_doc_is_current():
    """docs/TECHNIQUES.md must be regenerated when the library changes."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location("gen", root / "scripts" / "gen_techniques_md.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert (root / "docs" / "TECHNIQUES.md").read_text(encoding="utf-8") == gen.render(), (
        "run: python scripts/gen_techniques_md.py"
    )
