from datetime import datetime
import json
from flask import has_request_context, session
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash
import netaddr

from . import platforms

db = SQLAlchemy()


def now():
    return datetime.now().replace(microsecond=0)


PLATFORMS = {
    "juniper_junos": "Juniper Junos (EX2200 / EX2300 / EX3300)",
    "cisco_c1300": "Cisco Catalyst 1300 / CBS / SG",
    "cisco_ios": "Cisco IOS / IOS-XE",
    "sonicwall_sonicos": "SonicWall Firewall (SonicOS / NSa)",
}

MODELS = ["Auto", "EX2200", "EX2300", "EX3300", "C1300", "NSa", "Other"]  # Auto = detect from device
ROLES = ["access", "distribution", "core", "firewall"]

USER_ROLES = ["group-admin", "site-admin", "read-write", "read-only"]


user_sites = db.Table(
    "user_sites",
    db.Column("user_id", db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), primary_key=True),
    db.Column("site_id", db.Integer, db.ForeignKey("site.id", ondelete="CASCADE"), primary_key=True),
)


class Site(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(32), unique=True, nullable=False)   # e.g. MGMHC, MGMCI, MGM-Malar, MGM-Sevenhills
    name = db.Column(db.String(128), nullable=False)               # e.g. MGM Healthcare (Main)
    description = db.Column(db.String(256), default="")
    created_at = db.Column(db.DateTime, default=now)

    devices = db.relationship("Device", backref="site", lazy="dynamic", cascade="all, delete-orphan")
    credentials = db.relationship("Credential", backref="site", lazy="dynamic", cascade="all, delete-orphan")
    schedules = db.relationship("Schedule", backref="site", lazy="dynamic", cascade="all, delete-orphan")
    users = db.relationship("User", backref="site", lazy=True)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(128), nullable=True)
    password_hash = db.Column(db.String(256), nullable=False)
    must_change = db.Column(db.Boolean, default=False)
    role = db.Column(db.String(24), default="group-admin")  # group-admin | site-admin | read-write | read-only
    site_id = db.Column(db.Integer, db.ForeignKey("site.id"), nullable=True)  # primary / fallback site
    last_login_at = db.Column(db.DateTime, nullable=True)
    theme_look = db.Column(db.String(8), nullable=True)  # glass | normal
    theme_mode = db.Column(db.String(8), nullable=True)  # dark | light

    assigned_sites = db.relationship(
        "Site",
        secondary=user_sites,
        lazy="subquery",
        backref=db.backref("tagged_users", lazy=True),
    )

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)

    @property
    def is_group_admin(self):
        r = self.role or "group-admin"
        return r in ("group-admin", "admin")

    @property
    def is_site_admin(self):
        r = self.role or "group-admin"
        return r in ("group-admin", "admin", "site-admin")

    @property
    def is_admin(self):
        return self.is_site_admin

    @property
    def can_write(self):
        """Can add/edit/delete devices, credentials, schedules, settings."""
        r = self.role or "group-admin"
        return r in ("group-admin", "admin", "site-admin", "read-write")

    @property
    def can_backup(self):
        """Can trigger backups and reachability checks."""
        r = self.role or "group-admin"
        return r in ("group-admin", "admin", "site-admin", "read-write")

    @property
    def allowed_site_ids(self):
        if self.is_group_admin:
            return None  # all sites allowed
        ids = {s.id for s in self.assigned_sites}
        if self.site_id:
            ids.add(self.site_id)
        return sorted(list(ids))

    def has_site_access(self, site_id):
        if self.is_group_admin:
            return True
        if not site_id:
            return True
        allowed = self.allowed_site_ids
        return (site_id in allowed) if allowed is not None else True


class Credential(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey("site.id"), nullable=True, index=True)
    name = db.Column(db.String(64), nullable=False)
    username = db.Column(db.String(64), nullable=False)
    password_enc = db.Column(db.Text, nullable=False)
    secret_enc = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=now)

    devices = db.relationship("Device", backref="credential", lazy=True)

    @property
    def device_count(self):
        try:
            return self.devices.count()
        except (AttributeError, TypeError):
            return len(self.devices)


class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey("site.id"), nullable=True, index=True)
    name = db.Column(db.String(64), nullable=False)
    host = db.Column(db.String(128), nullable=False)
    port = db.Column(db.Integer, default=22)
    platform = db.Column(db.String(32), nullable=False, default="juniper_junos")
    model = db.Column(db.String(32), default="Auto")
    role = db.Column(db.String(16), default="access")
    group = db.Column(db.String(64), default="")
    location = db.Column(db.String(128), default="")
    is_vc = db.Column(db.Boolean, default=False)
    legacy_ssh = db.Column(db.Boolean, default=False)
    enabled = db.Column(db.Boolean, default=True)
    notes = db.Column(db.Text, default="")
    credential_id = db.Column(db.Integer, db.ForeignKey("credential.id"))

    status = db.Column(db.String(16), default="unknown")  # up | down | ssh-down | unknown
    ping_ms = db.Column(db.Float)
    last_checked = db.Column(db.DateTime)
    status_since = db.Column(db.DateTime)
    down_checks = db.Column(db.Integer, default=0)     # consecutive 'down' results (switch-down alerts)
    down_alerted = db.Column(db.Boolean, default=False)  # a down email went out for the current outage
    backup_fail_alerted = db.Column(db.Boolean, default=False)  # a backup-failed email went out for this failure streak
    hostname = db.Column(db.String(128))  # the switch's own hostname (show version) - what LLDP neighbours report

    sw_version = db.Column(db.String(128))
    hw_model = db.Column(db.String(128))
    serial = db.Column(db.String(64))
    vc_members_json = db.Column(db.Text)

    last_backup_at = db.Column(db.DateTime)
    last_backup_status = db.Column(db.String(16))  # success | error | changed
    last_backup_error = db.Column(db.Text)

    backups = db.relationship("Backup", backref="device", cascade="all, delete-orphan", lazy="dynamic", order_by="desc(Backup.created_at)")

    rack_id = db.Column(db.Integer, db.ForeignKey("dcim_rack.id", ondelete="SET NULL"), nullable=True, index=True)
    rack_position = db.Column(db.Integer, nullable=True)  # Top RU unit position
    rack_face = db.Column(db.String(10), default="front")  # front | rear | both
    rack_height = db.Column(db.Integer, default=1)  # Height in RUs (1, 2, 3, 4...)

    @property
    def platform_label(self):
        return PLATFORMS.get(self.platform, self.platform)

    @property
    def model_label(self):
        return self.hw_model or ("not detected yet" if self.model == "Auto" else self.model)

    @property
    def profile(self):
        return platforms.profile(self.platform)

    @property
    def is_juniper(self):
        return self.profile.family == "juniper"

    @property
    def is_sonicwall(self):
        return self.profile.family == "sonicwall"

    @property
    def is_firewall(self):
        return (self.role or "") == "firewall" or self.is_sonicwall

    @property
    def vc_members(self):
        if not self.vc_members_json:
            return []
        try:
            return json.loads(self.vc_members_json)
        except Exception:
            return []

    @property
    def vc_degraded(self):
        if not getattr(self, 'is_vc', False) or not self.vc_members:
            return False
        return any(m.get('status', '').lower() not in ('prsnt', 'present', 'master', 'backup') for m in self.vc_members)


class Backup(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("device.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=now, index=True)
    status = db.Column(db.String(16), default="success")  # success | changed | error
    config_hash = db.Column(db.String(64))
    lines_added = db.Column(db.Integer, default=0)
    lines_deleted = db.Column(db.Integer, default=0)
    lines_removed = db.Column(db.Integer, default=0)
    error_message = db.Column(db.Text)
    trigger = db.Column(db.String(32), default="manual")  # manual | schedule | webhook | git-sync
    pinned = db.Column(db.Boolean, default=False)
    commit_sha = db.Column(db.String(40), index=True)
    commit_author = db.Column(db.String(128))
    commit_message = db.Column(db.Text)
    changed = db.Column(db.Boolean, default=False)
    path = db.Column(db.String(256))
    set_path = db.Column(db.String(256))
    info_path = db.Column(db.String(256))
    exp_path = db.Column(db.String(256))
    size = db.Column(db.Integer, default=0)
    sha256 = db.Column(db.String(64))
    last_commit = db.Column(db.String(64))
    git_commit = db.Column(db.String(64))

    @property
    def previous(self):
        return (Backup.query.filter(Backup.device_id == self.device_id, Backup.created_at < self.created_at)
                .order_by(Backup.created_at.desc()).first())


class Schedule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey("site.id"), nullable=True, index=True)
    name = db.Column(db.String(64), nullable=False)
    frequency = db.Column(db.String(32), default="daily")
    time = db.Column(db.String(16), default="02:00")
    day_of_week = db.Column(db.String(64), default="sun")
    day_of_month = db.Column(db.Integer, default=1)
    cron = db.Column(db.String(64), default="")
    target = db.Column(db.String(16), default="all")  # all | group | role | platform | devices
    # group / role / platform: JSON list of values (older rows hold one plain value);
    # devices: comma-separated device ids.
    target_value = db.Column(db.Text, default="")
    exclude_devices = db.Column(db.Text, default="")  # comma-separated device ids never backed up
    enabled = db.Column(db.Boolean, default=True)
    last_run = db.Column(db.DateTime)
    last_result = db.Column(db.String(32))
    next_run = db.Column(db.DateTime)

    @property
    def target_values(self) -> list[str]:
        """The groups, roles or platforms this schedule backs up."""
        raw = (self.target_value or "").strip()
        if not raw.startswith("["):
            return [raw] if raw else []
        try:
            vals = json.loads(raw)
        except ValueError:
            return []
        return [str(v) for v in vals if str(v).strip()] if isinstance(vals, list) else []

    @property
    def device_ids(self) -> list[int]:
        """Device ids for the 'devices' target."""
        return _id_list(self.target_value)

    @property
    def excluded_ids(self) -> list[int]:
        return _id_list(self.exclude_devices)


def _id_list(csv: str | None) -> list[int]:
    return [int(x) for x in (csv or "").split(",") if x.strip().isdigit()]


class Job(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(32), default="backup")
    trigger = db.Column(db.String(64), default="manual")
    started = db.Column(db.DateTime, default=now)
    finished = db.Column(db.DateTime)
    total = db.Column(db.Integer, default=0)
    done = db.Column(db.Integer, default=0)
    ok = db.Column(db.Integer, default=0)
    failed = db.Column(db.Integer, default=0)
    unchanged = db.Column(db.Integer, default=0)
    status = db.Column(db.String(16), default="running")
    created_at = db.Column(db.DateTime, default=now)
    finished_at = db.Column(db.DateTime)
    completed = db.Column(db.Integer, default=0)
    errors = db.Column(db.Integer, default=0)
    details_json = db.Column(db.Text)

    @property
    def details(self):
        try:
            return json.loads(self.details_json or "{}")
        except Exception:
            return {}

    def set_details(self, d):
        self.details_json = json.dumps(d)


class LogEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime, default=now, index=True)
    level = db.Column(db.String(10), default="INFO", index=True)  # INFO | WARN | ERROR
    category = db.Column(db.String(32), default="general", index=True)
    device_id = db.Column(db.Integer, db.ForeignKey("device.id", ondelete="SET NULL"), nullable=True, index=True)
    device_name = db.Column(db.String(128), nullable=True)
    user = db.Column(db.String(64), default="")
    message = db.Column(db.Text, nullable=False)
    details = db.Column(db.Text, nullable=True)

    device = db.relationship("Device", backref="logs")


class AlertMessage(db.Model):
    """One email sent by an alert trigger: who receives it and how it is worded (Alerts page)."""
    id = db.Column(db.Integer, primary_key=True)
    trigger = db.Column(db.String(32), nullable=False, index=True)  # switch_down | backup_failed | config_changed
    name = db.Column(db.String(64), nullable=False, default="Network team")
    enabled = db.Column(db.Boolean, default=True)
    to_group_admins = db.Column(db.Boolean, default=True)
    to_site_admins = db.Column(db.Boolean, default=True)
    extra_emails = db.Column(db.Text, default="")      # comma / newline separated
    site_ids_json = db.Column(db.Text, default="[]")   # [] = all sites
    subject = db.Column(db.String(255), default="")    # blank = default wording
    intro = db.Column(db.Text, default="")
    outro = db.Column(db.Text, default="")
    recovery_subject = db.Column(db.String(255), default="")  # switch_down only
    recovery_intro = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=now)
    updated_at = db.Column(db.DateTime, default=now, onupdate=now)

    @property
    def site_ids(self):
        try:
            return [int(x) for x in json.loads(self.site_ids_json or "[]")]
        except (ValueError, TypeError):
            return []

    @site_ids.setter
    def site_ids(self, ids):
        self.site_ids_json = json.dumps(sorted({int(x) for x in ids or []}))

    @property
    def extra_list(self):
        import re
        return [e.strip() for e in re.split(r"[,;\s]+", self.extra_emails or "") if e.strip()]


class MacSighting(db.Model):
    """MAC/IP history: one row per (mac, switch, edge port, vlan) with when it was first and last seen there."""
    __tablename__ = "mac_sighting"
    __table_args__ = (db.UniqueConstraint("mac", "device_id", "port", "vlan", name="uq_mac_sighting_place"),
                      db.Index("ix_mac_sighting_device_port", "device_id", "port"))
    id = db.Column(db.Integer, primary_key=True)
    mac = db.Column(db.String(12), nullable=False, index=True)    # clean lowercase hex, 12 chars
    ip = db.Column(db.String(45), nullable=True, index=True)      # latest IP seen in ARP for this MAC
    device_id = db.Column(db.Integer, db.ForeignKey("device.id"), nullable=False)
    port = db.Column(db.String(64), nullable=False)
    vlan = db.Column(db.String(64), nullable=False, default="")
    first_seen = db.Column(db.DateTime, nullable=False, default=now)
    last_seen = db.Column(db.DateTime, nullable=False, default=now, index=True)

    device = db.relationship("Device")


class Setting(db.Model):
    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.String(512))


DEFAULT_SETTINGS = {
    "retention_count": "60",        # keep at most N backups per device (0 = unlimited)
    "retention_days": "365",        # delete backups older than N days (0 = never)
    "skip_unchanged": "0",          # 1 = don't store a new file when config is identical
    "ping_interval_min": "5",       # reachability poll interval (0 = disabled)
    "log_retention_days": "180",
    "max_workers": "8",             # parallel SSH sessions
    "ssh_timeout": "30",
    "read_timeout": "180",
    "sonicwall_exp_enabled": "1",   # also export native .exp/.epf via ephemeral SCP during SonicWall backups
    "sonicwall_exp_scp_host": "",   # optional override IP for SonicWall -> vault SCP callback (blank = auto-detect)
    "sonicwall_exp_scp_port": "22", # SonicOS 8 always connects on port 22
    # MAC/IP history (scheduled sweep of the switches' MAC and ARP tables; off until switched on)
    "mac_history_enabled": "0",
    "mac_history_interval_hours": "4",
    "mac_history_retention_days": "90",
    "mac_history_last_run": "",      # set by the sweep, not by the Settings form
    "mac_history_last_result": "",
    "smtp_enabled": "1",
    "smtp_host": "smtp.office365.com",
    "smtp_port": "587",
    "smtp_encryption": "starttls",   # starttls | ssl | plain
    "smtp_user": "donotreply@mgmhealthcare.in",
    "smtp_pass_enc": "",
    "smtp_from_name": "MGM Networkvault",
    "smtp_from": "donotreply@mgmhealthcare.in",
    "app_url": "",                  # external base URL (e.g. https://networkvault.mgmhealthcare.in)
    "alert_down_enabled": "1",
    "alert_down_checks": "2",       # consecutive failed reachability checks before emailing
    "alert_down_recovery": "1",     # also email when a switch comes back
    "alert_backup_enabled": "1",    # email when a backup fails (once per failure streak)
    "alert_change_enabled": "1",    # email when a backup finds a configuration change
    "alert_change_manual": "1",     # ... including changes found by manual backups
    "alert_change_diff_lines": "40",  # diff lines shown in the change email (0 = none)
    "alert_style_color": "#25366C",
    "alert_style_logo": "1",
    "alert_style_footer": "Sent by MGM Network Vault. Manage alerts in Network Vault → Alerts.",
    "git_enabled": "0",
    "git_url": "",
    "git_branch": "main",           # used only before a site has its own branch
    "git_token_enc": "",
    "git_author_name": "MGM Network Vault",
    "git_author_email": "network-vault@mgmhealthcare.local",
    "git_redact": "1",              # mask secrets in the GitHub copy
    "git_tag_runs": "1",            # annotated tag per backup run
    "git_last_push": "",
    "git_last_error": "",
}


def get_setting(key):
    s = db.session.get(Setting, key)
    return s.value if s else DEFAULT_SETTINGS.get(key)


def get_int(key):
    try:
        return int(get_setting(key))
    except (TypeError, ValueError):
        return int(DEFAULT_SETTINGS[key])


def get_bool(key):
    return get_setting(key) == "1"


def set_setting(key, value):
    s = db.session.get(Setting, key)
    if s:
        s.value = str(value)
    else:
        db.session.add(Setting(key=key, value=str(value)))


def password_version(user):
    """Short fingerprint of a user's password hash, stored in the session at login.
    Any password change alters it, which invalidates that user's other sessions."""
    import hashlib
    return hashlib.sha256((user.password_hash or "").encode()).hexdigest()[:16]


class VRF(db.Model):
    __tablename__ = 'ipam_vrf'
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey('site.id', ondelete='CASCADE'), nullable=True)
    name = db.Column(db.String(64), nullable=False)
    rd = db.Column(db.String(32), nullable=True)  # Route Distinguisher e.g. 65000:100
    description = db.Column(db.String(256), default='')
    enforce_unique = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=now)

    site = db.relationship('Site', backref=db.backref('vrfs', lazy='dynamic', cascade='all, delete-orphan'))
    prefixes = db.relationship('Prefix', backref='vrf', lazy='dynamic')
    ip_addresses = db.relationship('IPAddress', backref='vrf', lazy='dynamic')

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'rd': self.rd or '',
            'description': self.description or '',
            'site_id': self.site_id,
            'site_name': self.site.name if self.site else 'Global (All Sites)',
            'site_code': self.site.code if self.site else 'GLOBAL',
            'prefix_count': self.prefixes.count(),
            'ip_count': self.ip_addresses.count(),
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M') if self.created_at else ''
        }


class VLANGroup(db.Model):
    __tablename__ = 'ipam_vlan_group'
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey('site.id', ondelete='CASCADE'), nullable=True)
    name = db.Column(db.String(64), nullable=False)
    slug = db.Column(db.String(64), nullable=False)
    description = db.Column(db.String(256), default='')
    min_vid = db.Column(db.Integer, default=1)
    max_vid = db.Column(db.Integer, default=4094)
    created_at = db.Column(db.DateTime, default=now)

    site = db.relationship('Site', backref=db.backref('vlan_groups', lazy='dynamic', cascade='all, delete-orphan'))
    vlans = db.relationship('VLAN', backref='group', lazy='dynamic')

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'slug': self.slug,
            'description': self.description or '',
            'min_vid': self.min_vid,
            'max_vid': self.max_vid,
            'site_id': self.site_id,
            'site_name': self.site.name if self.site else 'Global (All Sites)',
            'site_code': self.site.code if self.site else 'GLOBAL',
            'vlan_count': self.vlans.count()
        }


class VLAN(db.Model):
    __tablename__ = 'ipam_vlan'
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey('site.id', ondelete='CASCADE'), nullable=True)
    group_id = db.Column(db.Integer, db.ForeignKey('ipam_vlan_group.id', ondelete='SET NULL'), nullable=True)
    vid = db.Column(db.Integer, nullable=False)  # 1-4094
    name = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(24), default='active')  # active | reserved | deprecated
    role = db.Column(db.String(32), default='')  # server, voice, mgmt, dmz, access
    description = db.Column(db.String(256), default='')
    
    qinq_role = db.Column(db.String(16), nullable=True)  # 'svlan' (Service Provider Outer) | 'cvlan' (Customer Inner) | None
    qinq_svlan_id = db.Column(db.Integer, db.ForeignKey('ipam_vlan.id', ondelete='SET NULL'), nullable=True)
    
    created_at = db.Column(db.DateTime, default=now)

    site = db.relationship('Site', backref=db.backref('vlans', lazy='dynamic', cascade='all, delete-orphan'))
    customer_vlans = db.relationship('VLAN', backref=db.backref('svlan', remote_side=[id]), lazy='dynamic')
    prefixes = db.relationship('Prefix', backref='vlan', lazy='dynamic')

    def to_dict(self):
        return {
            'id': self.id,
            'vid': self.vid,
            'name': self.name,
            'status': self.status,
            'role': self.role or '',
            'description': self.description or '',
            'group_id': self.group_id,
            'group_name': self.group.name if self.group else 'None',
            'site_id': self.site_id,
            'site_name': self.site.name if self.site else 'Global',
            'site_code': self.site.code if self.site else 'GLOBAL',
            'qinq_role': self.qinq_role or '',
            'qinq_svlan_id': self.qinq_svlan_id,
            'qinq_svlan_name': f'VLAN {self.svlan.vid} ({self.svlan.name})' if self.svlan else '',
            'prefix_count': self.prefixes.count()
        }


class Prefix(db.Model):
    __tablename__ = 'ipam_prefix'
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey('site.id', ondelete='CASCADE'), nullable=True)
    vrf_id = db.Column(db.Integer, db.ForeignKey('ipam_vrf.id', ondelete='SET NULL'), nullable=True)
    vlan_id = db.Column(db.Integer, db.ForeignKey('ipam_vlan.id', ondelete='SET NULL'), nullable=True)
    prefix = db.Column(db.String(50), nullable=False)  # e.g. 10.10.0.0/16 or 2001:db8::/32
    family = db.Column(db.Integer, default=4)  # 4 or 6
    status = db.Column(db.String(24), default='active')  # active | reserved | deprecated | container
    role = db.Column(db.String(32), default='')  # Management, Loopback, Access, Point-to-Point, VIP
    is_pool = db.Column(db.Boolean, default=False)
    description = db.Column(db.String(256), default='')
    created_at = db.Column(db.DateTime, default=now)

    site = db.relationship('Site', backref=db.backref('prefixes', lazy='dynamic', cascade='all, delete-orphan'))
    ip_addresses = db.relationship('IPAddress', backref='prefix_rel', lazy='dynamic')

    @property
    def network(self):
        try:
            return netaddr.IPNetwork(self.prefix)
        except Exception:
            return None

    def calculate_utilization(self):
        net = self.network
        if not net:
            return 0, 0, 0
        total_usable = net.size if net.version == 6 or net.prefixlen >= 31 else max(1, net.size - 2)
        seen = set()

        def _add_if_in_net(raw):
            if not raw:
                return
            ip_str = str(raw).split('/', 1)[0].strip()
            if not ip_str:
                return
            try:
                addr = netaddr.IPAddress(ip_str)
            except Exception:
                return
            if addr.version == net.version and addr in net:
                seen.add(str(addr))

        # 1. Explicit IPAM allocations (linked to this prefix or matching its CIDR)
        for (addr_str,) in self.ip_addresses.with_entities(IPAddress.address).all():
            _add_if_in_net(addr_str)
        ip_q = IPAddress.query.with_entities(IPAddress.address).filter(IPAddress.address.isnot(None))
        if self.site_id is not None:
            ip_q = ip_q.filter(db.or_(IPAddress.site_id == self.site_id, IPAddress.site_id.is_(None)))
        for (addr_str,) in ip_q.all():
            _add_if_in_net(addr_str)

        # 2. Discovered ARP/MAC sightings inside this subnet
        mac_q = db.session.query(MacSighting.ip).filter(MacSighting.ip.isnot(None), MacSighting.ip != '')
        if self.site_id is not None:
            mac_q = mac_q.join(Device, MacSighting.device_id == Device.id).filter(Device.site_id == self.site_id)
        for (addr_str,) in mac_q.distinct().all():
            _add_if_in_net(addr_str)

        # 3. Managed device IPs inside this subnet
        dev_q = Device.query.with_entities(Device.host).filter(Device.host.isnot(None), Device.host != '')
        if self.site_id is not None:
            dev_q = dev_q.filter(Device.site_id == self.site_id)
        for (host_str,) in dev_q.distinct().all():
            _add_if_in_net(host_str)

        ips_count = len(seen)
        pct = round((ips_count / total_usable) * 100, 1) if total_usable > 0 else 0
        return total_usable, ips_count, min(100.0, pct)

    def to_dict(self):
        total, used, pct = self.calculate_utilization()
        net = self.network
        return {
            'id': self.id,
            'prefix': self.prefix,
            'family': self.family,
            'status': self.status,
            'role': self.role or '',
            'is_pool': self.is_pool,
            'description': self.description or '',
            'site_id': self.site_id,
            'site_name': self.site.name if self.site else 'Global',
            'site_code': self.site.code if self.site else 'GLOBAL',
            'vrf_id': self.vrf_id,
            'vrf_name': self.vrf.name if self.vrf else 'Global',
            'vlan_id': self.vlan_id,
            'vlan_name': f'VLAN {self.vlan.vid} - {self.vlan.name}' if self.vlan else '',
            'vlan_vid': self.vlan.vid if self.vlan else None,
            'total_addresses': total,
            'allocated_addresses': used,
            'utilization_pct': pct,
            'broadcast': str(net.broadcast) if net and net.version == 4 else '',
            'netmask': str(net.netmask) if net else '',
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M') if self.created_at else ''
        }


class IPAddress(db.Model):
    __tablename__ = 'ipam_ip_address'
    id = db.Column(db.Integer, primary_key=True)
    prefix_id = db.Column(db.Integer, db.ForeignKey('ipam_prefix.id', ondelete='SET NULL'), nullable=True)
    vrf_id = db.Column(db.Integer, db.ForeignKey('ipam_vrf.id', ondelete='SET NULL'), nullable=True)
    site_id = db.Column(db.Integer, db.ForeignKey('site.id', ondelete='CASCADE'), nullable=True)
    address = db.Column(db.String(50), nullable=False)  # e.g. 10.10.1.5/24 or 10.10.1.5
    family = db.Column(db.Integer, default=4)
    status = db.Column(db.String(24), default='active')  # active | reserved | deprecated | dhcp | slaac
    role = db.Column(db.String(32), default='')  # loopback | secondary | anycast | vip | vrrp | hsrp
    dns_name = db.Column(db.String(256), default='')
    description = db.Column(db.String(256), default='')
    
    device_id = db.Column(db.Integer, db.ForeignKey('device.id', ondelete='SET NULL'), nullable=True)
    interface_name = db.Column(db.String(64), default='')
    
    fhrp_group_id = db.Column(db.Integer, db.ForeignKey('ipam_fhrp_group.id', ondelete='SET NULL'), nullable=True)
    created_at = db.Column(db.DateTime, default=now)

    site = db.relationship('Site', backref=db.backref('ip_addresses', lazy='dynamic', cascade='all, delete-orphan'))
    device = db.relationship('Device', backref=db.backref('assigned_ips', lazy='dynamic'))

    def to_dict(self):
        return {
            'id': self.id,
            'address': self.address,
            'family': self.family,
            'status': self.status,
            'role': self.role or '',
            'dns_name': self.dns_name or '',
            'description': self.description or '',
            'prefix_id': self.prefix_id,
            'prefix_str': self.prefix_rel.prefix if self.prefix_rel else '',
            'vrf_id': self.vrf_id,
            'vrf_name': self.vrf.name if self.vrf else 'Global',
            'site_id': self.site_id,
            'site_name': self.site.name if self.site else 'Global',
            'site_code': self.site.code if self.site else 'GLOBAL',
            'device_id': self.device_id,
            'device_name': self.device.name if self.device else '',
            'interface_name': self.interface_name or '',
            'fhrp_group_id': self.fhrp_group_id,
            'fhrp_group_name': f'{self.fhrp_group.protocol.upper()} Group {self.fhrp_group.group_id}' if self.fhrp_group else '',
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M') if self.created_at else ''
        }


class FHRPGroup(db.Model):
    __tablename__ = 'ipam_fhrp_group'
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey('site.id', ondelete='CASCADE'), nullable=True)
    protocol = db.Column(db.String(16), default='vrrp')  # vrrp | hsrp | glbp | carp
    group_id = db.Column(db.Integer, nullable=False)  # Virtual router identifier (0-255)
    auth_type = db.Column(db.String(24), default='none')  # none | plaintext | md5
    auth_key = db.Column(db.String(64), nullable=True)
    virtual_ip = db.Column(db.String(50), nullable=True)  # VIP address
    description = db.Column(db.String(256), default='')
    created_at = db.Column(db.DateTime, default=now)

    site = db.relationship('Site', backref=db.backref('fhrp_groups', lazy='dynamic', cascade='all, delete-orphan'))
    vip_addresses = db.relationship('IPAddress', backref='fhrp_group', lazy='dynamic')
    members = db.relationship('FHRPGroupAssignment', backref='group', lazy='dynamic', cascade='all, delete-orphan')

    def to_dict(self):
        return {
            'id': self.id,
            'protocol': self.protocol.upper(),
            'group_id': self.group_id,
            'auth_type': self.auth_type,
            'virtual_ip': self.virtual_ip or '',
            'description': self.description or '',
            'site_id': self.site_id,
            'site_name': self.site.name if self.site else 'Global',
            'site_code': self.site.code if self.site else 'GLOBAL',
            'member_count': self.members.count(),
            'members': [m.to_dict() for m in self.members.all()]
        }


class FHRPGroupAssignment(db.Model):
    __tablename__ = 'ipam_fhrp_assignment'
    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey('ipam_fhrp_group.id', ondelete='CASCADE'), nullable=False)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id', ondelete='CASCADE'), nullable=False)
    interface_name = db.Column(db.String(64), default='')  # e.g. vlan.10 or ge-0/0/0
    priority = db.Column(db.Integer, default=100)  # 1-255 (Higher is Master)
    created_at = db.Column(db.DateTime, default=now)

    device = db.relationship('Device')

    def to_dict(self):
        return {
            'id': self.id,
            'device_id': self.device_id,
            'device_name': self.device.name if self.device else '',
            'interface_name': self.interface_name or '',
            'priority': self.priority
        }


class RackGroup(db.Model):
    __tablename__ = 'dcim_rack_group'
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey('site.id', ondelete='CASCADE'), nullable=True, index=True)
    name = db.Column(db.String(64), nullable=False)  # e.g. "Server Room 1", "MDF Data Center", "IDF Closet 2F"
    description = db.Column(db.String(256), default='')
    created_at = db.Column(db.DateTime, default=now)

    site = db.relationship('Site', backref=db.backref('rack_groups', lazy=True))
    racks = db.relationship('Rack', backref='group', lazy='dynamic', cascade='all, delete-orphan')

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description or '',
            'site_id': self.site_id,
            'site_name': self.site.name if self.site else 'Global',
            'rack_count': self.racks.count()
        }


class Rack(db.Model):
    __tablename__ = 'dcim_rack'
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey('site.id', ondelete='CASCADE'), nullable=True, index=True)
    group_id = db.Column(db.Integer, db.ForeignKey('dcim_rack_group.id', ondelete='SET NULL'), nullable=True, index=True)
    name = db.Column(db.String(64), nullable=False)  # e.g. "MDF-RACK-01", "IDF-1-CAB"
    facility_id = db.Column(db.String(64), default='')  # Row 1, Pos 3
    status = db.Column(db.String(24), default='active')  # active | planned | reserved | deprecated
    role = db.Column(db.String(32), default='network')  # network | server | storage | idf | core
    u_height = db.Column(db.Integer, default=42)  # Typically 42, 48, 24, 12
    desc_units = db.Column(db.Boolean, default=True)  # True = 42 at top down to 1 at bottom
    outer_width = db.Column(db.Integer, default=600)  # mm (19" standard frame)
    outer_depth = db.Column(db.Integer, default=1000)  # mm
    comments = db.Column(db.Text, default='')
    created_at = db.Column(db.DateTime, default=now)

    site = db.relationship('Site', backref=db.backref('racks', lazy=True))
    devices = db.relationship('Device', backref='rack', lazy='dynamic', foreign_keys='Device.rack_id')
    reservations = db.relationship('RackReservation', backref='rack', lazy='dynamic', cascade='all, delete-orphan')

    def calculate_utilization(self):
        total = self.u_height or 42
        occupied = 0
        for d in self.devices.all():
            if d.rack_position:
                occupied += (d.rack_height or 1)
        reserved = 0
        for r in self.reservations.all():
            reserved += (r.height or 1)
        used = occupied + reserved
        pct = round((used / total) * 100, 1) if total > 0 else 0
        return {
            'total': total,
            'occupied': occupied,
            'reserved': reserved,
            'available': max(0, total - used),
            'pct': min(100.0, pct)
        }

    def get_elevation(self, face='front'):
        """Generate elevation unit by unit from top to bottom."""
        total = self.u_height or 42
        dev_map = {}
        for d in self.devices.all():
            if d.rack_position and (d.rack_face in ('both', face)):
                h = d.rack_height or 1
                pos = d.rack_position
                for u in range(pos - h + 1, pos + 1):
                    dev_map[u] = {
                        'device': {
                            'id': d.id,
                            'name': d.name,
                            'model': d.model or d.hw_model or d.platform,
                            'role': d.role,
                            'host': d.host,
                            'status': d.status,
                            'height': h,
                            'position': pos,
                            'face': d.rack_face or 'front',
                            'last_backup_status': d.last_backup_status
                        },
                        'is_primary': (u == pos),
                        'span': h
                    }

        res_map = {}
        for r in self.reservations.all():
            pos = r.unit
            h = r.height or 1
            for u in range(pos - h + 1, pos + 1):
                res_map[u] = {
                    'reservation': {
                        'id': r.id,
                        'description': r.description,
                        'user': r.user,
                        'height': h,
                        'unit': pos
                    },
                    'is_primary': (u == pos),
                    'span': h
                }

        unit_range = range(total, 0, -1) if self.desc_units else range(1, total + 1)
        units = []
        for u in unit_range:
            slot = {'unit': u, 'occupied': False, 'reserved': False}
            if u in dev_map:
                slot['occupied'] = True
                slot['device'] = dev_map[u]['device']
                slot['is_primary'] = dev_map[u]['is_primary']
                slot['span'] = dev_map[u]['span']
            elif u in res_map:
                slot['reserved'] = True
                slot['reservation'] = res_map[u]['reservation']
                slot['is_primary'] = res_map[u]['is_primary']
                slot['span'] = res_map[u]['span']
            units.append(slot)
        return units

    def to_dict(self, include_elevation=False, face='front'):
        util = self.calculate_utilization()
        data = {
            'id': self.id,
            'name': self.name,
            'facility_id': self.facility_id or '',
            'status': self.status or 'active',
            'role': self.role or 'network',
            'u_height': self.u_height or 42,
            'desc_units': self.desc_units,
            'outer_width': self.outer_width or 600,
            'outer_depth': self.outer_depth or 1000,
            'site_id': self.site_id,
            'site_name': self.site.name if self.site else 'Global',
            'site_code': self.site.code if self.site else 'GLOBAL',
            'group_id': self.group_id,
            'group_name': self.group.name if self.group else 'Unassigned',
            'device_count': self.devices.count(),
            'utilization': util,
            'comments': self.comments or ''
        }
        if include_elevation:
            data['elevation'] = self.get_elevation(face)
        return data


class RackReservation(db.Model):
    __tablename__ = 'dcim_rack_reservation'
    id = db.Column(db.Integer, primary_key=True)
    rack_id = db.Column(db.Integer, db.ForeignKey('dcim_rack.id', ondelete='CASCADE'), nullable=False, index=True)
    unit = db.Column(db.Integer, nullable=False)  # Starting RU
    height = db.Column(db.Integer, default=1)  # Number of RUs
    description = db.Column(db.String(256), nullable=False)  # e.g. "Reserved for Future Spine Switch"
    user = db.Column(db.String(64), default='')
    created_at = db.Column(db.DateTime, default=now)

    def to_dict(self):
        return {
            'id': self.id,
            'rack_id': self.rack_id,
            'unit': self.unit,
            'height': self.height,
            'description': self.description,
            'user': self.user or '',
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M') if self.created_at else ''
        }


class TopologyLink(db.Model):
    """Discovered LLDP/CDP neighbour link from a Vault switch."""
    __tablename__ = "topology_link"
    __table_args__ = (
        db.Index("ix_topology_link_src", "src_device_id"),
        db.Index("ix_topology_link_dst", "dst_device_id"),
    )
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey("site.id", ondelete="CASCADE"), nullable=True, index=True)
    src_device_id = db.Column(db.Integer, db.ForeignKey("device.id", ondelete="CASCADE"), nullable=False)
    src_port = db.Column(db.String(64), nullable=False, default="")
    src_parent = db.Column(db.String(64), nullable=False, default="")
    dst_device_id = db.Column(db.Integer, db.ForeignKey("device.id", ondelete="SET NULL"), nullable=True)
    dst_name = db.Column(db.String(128), nullable=False, default="")
    dst_port = db.Column(db.String(64), nullable=False, default="")
    dst_mgmt_ip = db.Column(db.String(64), nullable=False, default="")
    protocol = db.Column(db.String(16), nullable=False, default="lldp")
    discovered_at = db.Column(db.DateTime, nullable=False, default=now)

    src_device = db.relationship("Device", foreign_keys=[src_device_id])
    dst_device = db.relationship("Device", foreign_keys=[dst_device_id])


def log_event(message, category="system", level="INFO", device=None, details=None, user=None, commit=True):
    if user is None:
        user = session.get("user") if has_request_context() else "scheduler"
    db.session.add(LogEntry(
        level=level, category=category, message=message[:512], details=details, user=user,
        device_id=device.id if device else None, device_name=device.name if device else None,
    ))
    if commit:
        db.session.commit()
