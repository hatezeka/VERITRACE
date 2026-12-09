from unittest.mock import Mock

import pytest

from vt_admission import supervisor


def test_worker_with_unreadable_proc_status_keeps_capacity(monkeypatch):
    read_epoch = Mock(side_effect=PermissionError)
    monkeypatch.setattr(supervisor, "process_start_ticks", read_epoch)
    store = Mock()
    store.reap.return_value = [{
        "admission_id": "job",
        "worker_host": "host",
        "worker_pid": 123,
        "worker_pid_start": "456",
        "fence": 1,
    }]
    sweeper = supervisor.Supervisor(store, Mock(), host="host")

    report = sweeper.sweep(enforce=True)

    assert report.unobservable_held == ["job"]
    store.confirm_terminated.assert_not_called()


@pytest.mark.parametrize("observed_epoch,signals", [("456", True), ("789", False)])
def test_termination_signals_only_the_verified_process_descriptor(monkeypatch, observed_epoch, signals):
    read_epoch = Mock(side_effect=[observed_epoch, None])
    send_signal = Mock()
    close = Mock()
    monkeypatch.setattr(supervisor, "process_start_ticks", read_epoch)
    monkeypatch.setattr(supervisor.os, "pidfd_open", Mock(return_value=7), raising=False)
    monkeypatch.setattr(supervisor.os, "close", close)
    monkeypatch.setattr(supervisor.os, "waitpid", Mock(side_effect=ChildProcessError))
    monkeypatch.setattr(supervisor.signal, "pidfd_send_signal", send_signal, raising=False)
    monkeypatch.setattr(supervisor.signal, "SIGKILL", 9, raising=False)
    sweeper = supervisor.Supervisor(Mock(), Mock(), host="host")

    assert sweeper._kill_verified(123, "456") is signals

    if signals:
        send_signal.assert_called_once_with(7, supervisor.signal.SIGKILL)
    else:
        send_signal.assert_not_called()
    close.assert_called_once_with(7)
