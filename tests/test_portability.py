"""Cross-platform portability tests.

Everything OS-specific is exercised here with subprocess/ctypes/filesystem
mocked, so these run and pass on macOS, Linux and Windows alike.
"""

import plistlib

import pytest

from whatsrunning import paths, schedule
from whatsrunning.platform import linux, windows
from whatsrunning.store import Store


# -- paths -------------------------------------------------------------------
def test_data_dir_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "_is_windows", lambda: True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData" / "Local"))
    assert paths.data_dir() == tmp_path / "AppData" / "Local" / "whatsrunning"


def test_data_dir_windows_without_localappdata(monkeypatch):
    monkeypatch.setattr(paths, "_is_windows", lambda: True)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert paths.data_dir().name == "whatsrunning"


# -- Windows platform --------------------------------------------------------
def test_windows_detect_network(monkeypatch):
    monkeypatch.setattr(windows, "detect_via_scapy",
                        lambda: ("Wi-Fi", "192.168.1.5", "192.168.1.1", 24))
    monkeypatch.setattr(windows, "_prefix_for_ip", lambda ip: 24)
    monkeypatch.setattr(windows, "_ifindex_for_ip", lambda ip: 12)
    monkeypatch.setattr(windows, "_wlan_interfaces", lambda: {"Wi-Fi": "HomeNet"})
    info = windows.detect_network()
    assert info is not None
    assert info.interface == "Wi-Fi" and info.gateway_ip == "192.168.1.1"
    assert info.is_wifi and info.ssid == "HomeNet"
    assert windows._state["ifindex"] == 12


def test_windows_forwarding_roundtrip(monkeypatch):
    windows._state["ifindex"] = 7
    state = {"IPv4": "Disabled", "IPv6": "Disabled"}

    def fake_ps(script, timeout=20):
        if "Set-NetIPInterface" in script:
            fam = "IPv6" if "IPv6" in script else "IPv4"
            state[fam] = "Enabled" if "Enabled" in script else "Disabled"
            return ""
        fam = "IPv6" if "IPv6" in script else "IPv4"
        return state[fam]

    monkeypatch.setattr(windows, "_ps", fake_ps)
    assert windows.get_forwarding() == "0"
    assert windows.set_forwarding("1") is True
    # IPv6 forwarding is left untouched on Windows (no IPv6 redirection there).
    assert state == {"IPv4": "Enabled", "IPv6": "Disabled"}
    assert windows.get_forwarding() == "1"
    assert windows.set_forwarding("0") is True
    assert state == {"IPv4": "Disabled", "IPv6": "Disabled"}


def test_windows_redirects(monkeypatch):
    state = {"val": "enabled"}

    def fake_run(cmd, timeout=15):
        if "show" in cmd:
            return f"   ICMP Redirects                        : {state['val']}\n"
        state["val"] = "disabled" if "icmpredirects=disabled" in cmd else "enabled"
        return ""

    monkeypatch.setattr(windows, "_run", fake_run)
    assert windows.get_redirects() == "1"
    assert windows.set_redirects("0") is True
    assert windows.get_redirects() == "0"


def test_windows_capture_ready(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setattr(windows.os.path, "exists",
                        lambda p: p.endswith("wpcap.dll"))
    assert windows.capture_ready() is True
    monkeypatch.setattr(windows.os.path, "exists", lambda p: False)
    monkeypatch.setattr(windows, "_scapy_has_pcap", lambda: False)
    # No DLL and no scapy pcap -> not ready (scapy conf may vary; force False).
    import types
    fake_conf = types.SimpleNamespace(use_pcap=False)
    monkeypatch.setitem(__import__("sys").modules, "scapy.config",
                        types.SimpleNamespace(conf=fake_conf))
    assert windows.capture_ready() is False


def test_windows_wlan_parsing(monkeypatch):
    sample = (
        "There is 1 interface on the system:\n\n"
        "    Name                   : Wi-Fi\n"
        "    State                  : connected\n"
        "    SSID                   : CoffeeShop\n")
    monkeypatch.setattr(windows, "_run", lambda cmd, timeout=15: sample)
    assert windows._wlan_interfaces() == {"Wi-Fi": "CoffeeShop"}
    assert windows.is_wifi_interface("Wi-Fi") is True
    assert windows.current_ssid("Wi-Fi") == "CoffeeShop"


def test_windows_enable_ansi_and_console_handler_are_safe():
    # On non-Windows these just swallow the missing ctypes.windll and return.
    windows.enable_ansi()
    windows.install_console_close_handler(lambda: None)


# -- Linux polish ------------------------------------------------------------
def test_linux_ssid_nmcli_fallback(monkeypatch):
    monkeypatch.setattr(linux.shutil, "which", lambda c: "/usr/bin/nmcli" if c == "nmcli" else None)
    monkeypatch.setattr(linux, "run",
                        lambda cmd, timeout=5: "no:OtherNet\nyes:MyHome\n")
    assert linux.current_ssid("wlan0") == "MyHome"


def test_linux_per_interface_redirects(monkeypatch):
    linux._state["iface"] = "wlan0"
    sets = {}
    monkeypatch.setattr(linux, "sysctl_set", lambda k, v: sets.__setitem__(k, v) or True)
    assert linux.set_redirects("0") is True
    assert sets["net.ipv4.conf.all.send_redirects"] == "0"
    assert sets["net.ipv4.conf.wlan0.send_redirects"] == "0"


def test_linux_capture_hint():
    assert "CAP_NET_RAW" in linux.capture_hint()
    assert linux.capture_ready() is True


# -- store: confirmed flag ---------------------------------------------------
def test_network_confirmed_flag(tmp_path):
    store = Store(tmp_path / "t.db")
    store.touch_network("aa:bb:cc:dd:ee:ff", gateway_ip="192.168.1.1")
    assert store.network_confirmed("aa:bb:cc:dd:ee:ff") is False
    store.confirm_network("aa:bb:cc:dd:ee:ff")
    assert store.network_confirmed("aa:bb:cc:dd:ee:ff") is True
    assert store.network_confirmed("00:00:00:00:00:00") is False
    store.close()


# -- spoof duration parsing --------------------------------------------------
def test_parse_duration():
    from whatsrunning.commands.spoof import parse_duration
    assert parse_duration(None) is None
    assert parse_duration("") is None
    assert parse_duration("120") == 120
    assert parse_duration("3h") == 10800
    assert parse_duration("90m") == 5400
    assert parse_duration("45s") == 45
    assert parse_duration("2h30m") == 9000
    for bad in ("nonsense", "3x", "h", "3h bananas"):
        with pytest.raises(ValueError):
            parse_duration(bad)


# -- schedule: parsing + content generators ----------------------------------
def test_schedule_parse_time_and_days():
    assert schedule.parse_time("18:00") == (18, 0)
    assert schedule.parse_time("8:05") == (8, 5)
    for bad in ("25:00", "18:70", "6pm", "1800"):
        with pytest.raises(ValueError):
            schedule.parse_time(bad)
    assert schedule.parse_days(None) == []
    assert schedule.parse_days("mon,tue") == ["mon", "tue"]
    assert schedule.parse_days("Tuesday,MON") == ["mon", "tue"]   # ordered, deduped
    with pytest.raises(ValueError):
        schedule.parse_days("funday")


def test_schedule_run_fields():
    run = schedule.ScheduledRun(hour=18, minute=0, duration="3h", days=["mon"])
    assert run.at == "18:00"
    assert run.id and run.label == f"whatsrunning-{run.id}"
    assert run.spoof_args() == ["spoof", "--unattended", "--duration", "3h"]


def test_launchd_plist_daily_and_weekly():
    daily = schedule.ScheduledRun(hour=18, minute=30, duration="3h", id="abc123")
    p = plistlib.loads(schedule.launchd_plist(daily))
    assert p["Label"] == "com.whatsrunning.abc123"
    assert p["StartCalendarInterval"] == {"Hour": 18, "Minute": 30}
    assert "spoof" in p["ProgramArguments"] and "--unattended" in p["ProgramArguments"]

    weekly = schedule.ScheduledRun(hour=9, minute=0, duration="1h",
                                   days=["mon", "sun"], id="def456")
    pw = plistlib.loads(schedule.launchd_plist(weekly))
    cal = pw["StartCalendarInterval"]
    assert isinstance(cal, list) and len(cal) == 2
    weekdays = sorted(c["Weekday"] for c in cal)
    assert weekdays == [0, 1]   # sun=0, mon=1


def test_systemd_units_and_cron_line():
    run = schedule.ScheduledRun(hour=18, minute=0, duration="3h",
                                days=["mon", "wed"], id="unit01")
    service, timer = schedule.systemd_units(run)
    assert "--unattended" in service and "--duration 3h" in service
    assert "OnCalendar=Mon Wed *-*-* 18:00:00" in timer
    assert "WantedBy=timers.target" in timer

    daily = schedule.ScheduledRun(hour=6, minute=15, duration="2h", id="cr0n")
    line = schedule.cron_line(daily)
    assert line.startswith("15 6 * * *")
    assert line.endswith("# whatsrunning-cr0n")

    weekly = schedule.ScheduledRun(hour=6, minute=0, duration="2h",
                                   days=schedule.parse_days("sun,sat"), id="cr0n2")
    assert schedule.cron_line(weekly).split()[4] == "6,0"   # ordered sat=6 then sun=0


def test_schtasks_args():
    daily = schedule.ScheduledRun(hour=18, minute=0, duration="3h", id="win01")
    args = schedule.schtasks_args(daily)
    assert args[:3] == ["schtasks", "/Create", "/TN"]
    assert "whatsrunning-win01" in args
    assert "/SC" in args and args[args.index("/SC") + 1] == "DAILY"
    assert "/RL" in args and args[args.index("/RL") + 1] == "HIGHEST"

    weekly = schedule.ScheduledRun(hour=18, minute=0, duration="3h",
                                   days=["mon", "fri"], id="win02")
    wargs = schedule.schtasks_args(weekly)
    assert wargs[wargs.index("/SC") + 1] == "WEEKLY"
    assert wargs[wargs.index("/D") + 1] == "MON,FRI"


# -- schedule backends (filesystem real, subprocess mocked) ------------------
def test_launchd_backend_add_list_remove(monkeypatch, tmp_path):
    monkeypatch.setattr(schedule, "_run", lambda cmd: (0, "", ""))
    b = schedule.LaunchdBackend()
    b.dir = tmp_path
    run = schedule.ScheduledRun(hour=18, minute=0, duration="3h", days=["mon"], id="rid1234")
    b.add(run)
    assert (tmp_path / "com.whatsrunning.rid1234.plist").exists()
    listed = b.list()
    assert listed and listed[0]["id"] == "rid1234"
    assert listed[0]["at"] == "18:00" and listed[0]["duration"] == "3h"
    assert listed[0]["days"] == "mon"
    assert b.remove("rid1234") is True
    assert b.list() == []
    assert b.remove("rid1234") is False


def test_systemd_backend_add_list_remove(monkeypatch, tmp_path):
    monkeypatch.setattr(schedule, "_run", lambda cmd: (0, "", ""))
    b = schedule.SystemdBackend()
    b.dir = tmp_path
    run = schedule.ScheduledRun(hour=18, minute=0, duration="90m", days=["tue"], id="sid5678")
    b.add(run)
    assert (tmp_path / "whatsrunning-sid5678.timer").exists()
    listed = b.list()
    assert listed and listed[0]["id"] == "sid5678"
    assert listed[0]["at"] == "18:00" and listed[0]["duration"] == "90m"
    assert listed[0]["days"] == "tue"
    assert b.remove("sid5678") is True
    assert b.list() == []


def test_cron_backend_add_list_remove(monkeypatch, tmp_path):
    table = {"lines": []}
    b = schedule.CronBackend()
    b.dir = tmp_path / "no-cron.d"     # no /etc/cron.d: falls back to root's crontab
    monkeypatch.setattr(b, "_read", lambda: list(table["lines"]))
    monkeypatch.setattr(b, "_write", lambda lines: table.__setitem__("lines", list(lines)))
    run = schedule.ScheduledRun(hour=7, minute=30, duration="1h", id="cid9012")
    b.add(run)
    listed = b.list()
    assert listed and listed[0]["id"] == "cid9012" and listed[0]["at"] == "07:30"
    assert b.remove("cid9012") is True
    assert b.list() == []


def test_backend_selector():
    assert schedule.backend() is not None   # whatever this OS is, we get one
