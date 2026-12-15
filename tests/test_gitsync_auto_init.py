"""Auto-initialization of per-site GitHub sync branches on first backup."""
import subprocess

from network_vault import gitsync
from network_vault.models import Backup, Device, Site, db, now, set_setting
from network_vault.util import BACKUP_DIR


def test_record_auto_initializes_new_site_branch(app, tmp_path):
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)

    with app.app_context():
        set_setting("git_enabled", "1")
        set_setting("git_url", str(bare))
        set_setting("git_author_name", "NV Test")
        set_setting("git_author_email", "nv@example.com")

        site = Site(code="MGM-NEW", name="MGM New Site")
        db.session.add(site)
        db.session.flush()

        dev = Device(name="NEW-SW1", host="10.99.0.1", platform="cisco_ios", site_id=site.id)
        db.session.add(dev)
        db.session.flush()

        cfg_rel = "NEW-SW1/NEW-SW1_1.conf"
        cfg_path = BACKUP_DIR / cfg_rel
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text("hostname NEW-SW1\n", encoding="utf-8")

        b1 = Backup(device_id=dev.id, path=cfg_rel, sha256="a" * 64, created_at=now())
        db.session.add(b1)
        db.session.commit()

        assert not (gitsync._site_repo("MGM-NEW") / ".git").exists()

        sha1 = gitsync.record(b1.id)
        assert sha1 is not None
        assert (gitsync._site_repo("MGM-NEW") / ".git").exists()

        gitsync.push("MGM-NEW", raise_errors=True)
        heads = subprocess.run(
            ["git", "--git-dir", str(bare), "show-ref", "--heads"],
            check=True, capture_output=True, text=True,
        ).stdout
        assert "refs/heads/MGM-NEW" in heads

        # If the local repo is wiped while the remote branch already exists, the next
        # backup fetches the existing remote branch first and fast-forwards cleanly.
        gitsync.reset_local()
        cfg_rel2 = "NEW-SW1/NEW-SW1_2.conf"
        (BACKUP_DIR / cfg_rel2).write_text("hostname NEW-SW1\nvlan 20\n", encoding="utf-8")
        b2 = Backup(device_id=dev.id, path=cfg_rel2, sha256="b" * 64, changed=True,
                    lines_added=1, created_at=now())
        db.session.add(b2)
        db.session.commit()

        sha2 = gitsync.record(b2.id)
        assert sha2 is not None
        gitsync.push("MGM-NEW", raise_errors=True)
