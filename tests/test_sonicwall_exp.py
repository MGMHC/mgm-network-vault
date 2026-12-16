"""Tests for SonicWall companion .exp backup via ephemeral SCP."""
import io
import zipfile
from contextlib import contextmanager
from pathlib import Path

import paramiko
import pytest
from scp import SCPClient

from network_vault import engine, scp_receiver, ssh
from network_vault.models import Backup, Credential, Device, LogEntry, Site, db, set_setting
from network_vault.util import BACKUP_DIR, encrypt


def test_ephemeral_scp_server_receives_file():
    payload = b"\x00\x01SONICWALL-EXP-TEST-PAYLOAD\xff\xfe" * 20
    with scp_receiver.EphemeralSCPServer(host="127.0.0.1", port=0) as srv:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect("127.0.0.1", port=srv.port, username=srv.username, password=srv.password,
                       look_for_keys=False, allow_agent=False, timeout=5)
        try:
            with SCPClient(client.get_transport()) as scp_cli:
                scp_cli.putfo(io.BytesIO(payload), "MGMHC-FW.exp", mode="0644")
        finally:
            client.close()

        got = srv.wait(timeout=5.0)
        assert got == payload
        assert srv.filename == "MGMHC-FW.exp"


def test_ephemeral_scp_server_rejects_bad_password():
    with scp_receiver.EphemeralSCPServer(host="127.0.0.1", port=0) as srv:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        with pytest.raises(paramiko.AuthenticationException):
            client.connect("127.0.0.1", port=srv.port, username=srv.username, password="wrong-password",
                           look_for_keys=False, allow_agent=False, timeout=5)
        client.close()


def _seed_sonicwall(app, code="TST"):
    with app.app_context():
        site = Site.query.filter_by(code=code).first()
        if not site:
            site = Site(code=code, name=f"Test Site {code}")
            db.session.add(site)
            db.session.flush()
        cred = Credential.query.filter_by(name=f"sw-cred-{code}").first()
        if not cred:
            cred = Credential(name=f"sw-cred-{code}", site_id=site.id, username="admin", password_enc=encrypt("pw"))
            db.session.add(cred)
            db.session.flush()
        dev = Device(
            name=f"{code}-FW-{id(site)}", host="192.0.2.10", platform="sonicwall_sonicos",
            role="firewall", site_id=site.id, credential_id=cred.id,
        )
        db.session.add(dev)
        db.session.commit()
        return dev.id


class _FakeConn:
    def send_command(self, cmd, **_kw):
        if "show current-config" in cmd:
            return (
                'model "NSa 4800"\n'
                "administration\n"
                "    firewall-name TST-FW\n"
                "    multiple-admin\n"
                "    password minimum-length 8\n"
                "    ipv6\n"
                "exit\n"
            )
        if "show status" in cmd:
            return "Model: NSa 4800\nFirmware Version: SonicOS 8.2.2-8015\nSerial Number: 18C241C5D602\n"
        return ""


def test_sonicwall_backup_stores_and_downloads_exp(app, admin, monkeypatch):
    dev_id = _seed_sonicwall(app)
    exp_bytes = b"ENCODED-SONICWALL-EXP-DATA"

    @contextmanager
    def fake_session(_device, retries=2):
        yield _FakeConn()

    monkeypatch.setattr(ssh, "session", fake_session)
    monkeypatch.setattr(scp_receiver, "collect_sonicwall_exp", lambda *a, **kw: exp_bytes)

    with app.app_context():
        set_setting("sonicwall_exp_enabled", "1")
        assert engine.backup_device(dev_id, trigger="manual", user="tester") == "ok"
        b = Backup.query.filter_by(device_id=dev_id).first()
        assert b is not None
        assert b.path.endswith(".conf")
        assert b.exp_path and b.exp_path.endswith(".exp")
        assert (BACKUP_DIR / b.exp_path).read_bytes() == exp_bytes
        bid = b.id
        exp_file = BACKUP_DIR / b.exp_path

    # Download .exp via web route
    resp = admin.get(f"/backups/{bid}/download?part=exp")
    assert resp.status_code == 200
    assert resp.data == exp_bytes
    assert resp.mimetype == "application/octet-stream"
    resp.close()

    # ZIP export includes .exp
    zresp = admin.get(f"/backups/zip?ids={bid}")
    assert zresp.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zresp.data)) as zf:
        names = zf.namelist()
        assert any(n.endswith(".conf") for n in names)
        assert any(n.endswith(".exp") for n in names)
    zresp.close()

    # Deleting backup removes .exp from disk
    with app.app_context():
        b = db.session.get(Backup, bid)
        engine.delete_backup(b)
        assert not exp_file.exists()


def test_sonicwall_backup_continues_when_exp_fails(app, monkeypatch):
    dev_id = _seed_sonicwall(app)

    @contextmanager
    def fake_session(_device, retries=2):
        yield _FakeConn()

    def boom(*_a, **_kw):
        raise TimeoutError("SCP port blocked by firewall")

    monkeypatch.setattr(ssh, "session", fake_session)
    monkeypatch.setattr(scp_receiver, "collect_sonicwall_exp", boom)

    with app.app_context():
        set_setting("sonicwall_exp_enabled", "1")
        assert engine.backup_device(dev_id, trigger="manual", user="tester") == "ok"
        b = Backup.query.filter_by(device_id=dev_id).first()
        assert b is not None
        assert b.path.endswith(".conf")
        assert b.exp_path is None
        warn = LogEntry.query.filter(LogEntry.level == "WARN", LogEntry.message.contains(".exp")).first()
        assert warn is not None


def test_gitsync_writes_binary_config_exp(app, tmp_path, monkeypatch):
    from network_vault import gitsync

    dev_id = _seed_sonicwall(app, code="GIT")
    exp_bytes = b"\x00\x01\xff\xfeBINARY-EXP-PAYLOAD"

    @contextmanager
    def fake_session(_device, retries=2):
        yield _FakeConn()

    monkeypatch.setattr(ssh, "session", fake_session)
    monkeypatch.setattr(scp_receiver, "collect_sonicwall_exp", lambda *a, **kw: exp_bytes)

    with app.app_context():
        set_setting("sonicwall_exp_enabled", "1")
        assert engine.backup_device(dev_id, trigger="manual", user="tester") == "ok"
        b = Backup.query.filter_by(device_id=dev_id).first()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        monkeypatch.setattr(gitsync, "git", lambda *a, **kw: None)
        gitsync._write_device_files(b.device, b, repo_dir)
        out = repo_dir / "devices" / engine.safe_name(b.device.name) / "config.exp"
        assert out.exists()
        assert out.read_bytes() == exp_bytes
