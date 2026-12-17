"""Junos commit syslog detection: trigger on commit completion, not mid-commit progress."""
from network_vault import syslog_listener


def test_junos_commit_triggers_only_on_completion():
    in_progress = [
        "<189>Dec 17 13:09:49 7F-RACK3-ACC-VC1 mgd[69530]: UI_COMMIT: User 'mgm-admin' requested 'commit' operation (comment: none)",
        "<190>Dec 17 13:10:17 7F-RACK3-ACC-VC1 mgd[69530]: UI_COMMIT_PROGRESS: Commit operation in progress: waiting for commit reply from fpc0",
        "<190>Dec 17 13:11:37 7F-RACK3-ACC-VC1 mgd[69530]: UI_COMMIT_PROGRESS: Commit operation in progress: ssync ends",
    ]
    for msg in in_progress:
        assert not syslog_listener.is_commit_message(msg)
        assert syslog_listener.is_commit_in_progress(msg)

    completed = [
        "<188>Oct 14 09:43:36 MGMH-CSW mgd[66043]: UI_COMMIT_COMPLETED:  : commit complete",
        "<190>Dec 17 13:11:37 7F-RACK3-ACC-VC1 mgd[69530]: UI_COMMIT_PROGRESS: Commit operation in progress: commit complete",
    ]
    for msg in completed:
        assert syslog_listener.is_commit_message(msg)
        assert not syslog_listener.is_commit_in_progress(msg)


def test_junos_show_system_commit_is_excluded():
    msg = "<190>Dec 17 13:12:57 7F-RACK3-ACC-VC1 mgd[69704]: UI_CMDLINE_READ_LINE: User 'mgm-admin', command 'show system commit | no-more '"
    assert not syslog_listener.is_commit_message(msg)
    assert not syslog_listener.is_commit_in_progress(msg)


def test_in_progress_postpones_only_existing_pending_timer():
    syslog_listener._pending_triggers.clear()
    assert not syslog_listener._postpone_pending_backup(999, 45)

    syslog_listener._queue_device_backup(999, "SW-TEST", "10.0.0.1", "UI_COMMIT_COMPLETED", 60)
    try:
        first_timer = syslog_listener._pending_triggers[999]["timer"]
        assert syslog_listener._postpone_pending_backup(999, 60)
        second_timer = syslog_listener._pending_triggers[999]["timer"]
        assert second_timer is not first_timer
        assert first_timer.finished.is_set() or not first_timer.is_alive()
    finally:
        with syslog_listener._lock:
            entry = syslog_listener._pending_triggers.pop(999, None)
            if entry and entry.get("timer"):
                entry["timer"].cancel()
