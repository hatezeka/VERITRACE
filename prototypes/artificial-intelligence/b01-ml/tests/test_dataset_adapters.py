import numpy as np
import pytest

from veritrace_b01.adapters import parse_bgl, parse_hdfs
from veritrace_b01.dataset import SchemaError, UnitDataset, build_csr
from veritrace_b01.synthetic import bgl_lines, hdfs_lines


def test_build_csr_known_answer():
    indptr, idx, cnt = build_csr(np.array([1, 0, 1, 1, 2]), np.array([3, 0, 3, 1, 0]), 4)
    assert indptr.tolist() == [0, 1, 3, 4, 4]
    assert idx.tolist() == [0, 1, 3, 0] and cnt.tolist() == [1, 1, 2, 1]


@pytest.fixture
def hdfs_files(tmp_path):
    lines, labels = hdfs_lines(300, 0.1)
    log = tmp_path / "HDFS.log"
    log.write_text("\n".join(lines + ["garbage line"]) + "\n")
    lab = tmp_path / "anomaly_label.csv"
    lab.write_text("BlockId,Label\n" + "".join(f"{b},{'Anomaly' if v else 'Normal'}\n" for b, v in labels.items()))
    return log, lab, labels


def test_parse_hdfs_synthetic(hdfs_files):
    log, lab, labels = hdfs_files
    ds, st = parse_hdfs(log, lab)
    assert st["parseFailures"] == 1 and st["units"] == 300 and st["labelledButUnobserved"] == 0
    assert dict(zip(ds.unit_ids.tolist(), ds.labels.tolist())) == labels
    assert all("blk_" not in k for k in ds.event_keys)
    assert int(ds.counts.sum()) == st["events"]


def test_parse_hdfs_label_errors(hdfs_files, tmp_path):
    log, lab, _ = hdfs_files
    bad = tmp_path / "bad.csv"
    bad.write_text(lab.read_text() + lab.read_text().splitlines()[1] + "\n")
    with pytest.raises(SchemaError, match="duplicate"):
        parse_hdfs(log, bad)
    bad.write_text("BlockId,Label\nblk_1,Maybe\n")
    with pytest.raises(SchemaError, match="invalid label"):
        parse_hdfs(log, bad)
    bad.write_text("Id,Label\n")
    with pytest.raises(SchemaError, match="header"):
        parse_hdfs(log, bad)


def test_parse_bgl_label_never_a_feature(tmp_path):
    lines = bgl_lines(2000, 0.05)
    # same message with and without alert tag must give the same event key
    lines.append("APPSEV 1000999999 2001.09.09 R00-M1 2001-09-09 R00-M1 RAS KERNEL INFO synthetic informational fixture event")
    p = tmp_path / "BGL.log"
    p.write_text("\n".join(lines + ["short"]) + "\n")
    ds, st = parse_bgl(p, 300)
    assert st["parseFailures"] == 1
    assert not any(k.startswith(("KERNDTLB", "APPSEV", "-")) for k in ds.event_keys)
    assert sum("synthetic informational" in k for k in ds.event_keys) == 1
    assert ds.labels.sum() >= 1 and "distinct_nodes" in ds.side


def test_save_load_roundtrip_and_tamper(hdfs_files, tmp_path):
    log, lab, _ = hdfs_files
    ds, _ = parse_hdfs(log, lab)
    p = tmp_path / "d.npz"
    ds.save(p)
    again = UnitDataset.load(p)
    assert again.content_digest() == ds.content_digest()
    meta = p.with_suffix(".meta.json")
    meta.write_text(meta.read_text().replace(ds.content_digest(), "0" * 64))
    with pytest.raises(SchemaError, match="digest"):
        UnitDataset.load(p)


def test_validate_rejects_bad_records(hdfs_files):
    log, lab, _ = hdfs_files
    ds, _ = parse_hdfs(log, lab)
    s = ds.subset(np.arange(10))
    s.validate()
    s.t_end = s.t_start - 1
    with pytest.raises(SchemaError, match="precedes"):
        s.validate()
    s = ds.subset(np.arange(10))
    s.labels = s.labels.copy()
    s.labels[0] = 2
    with pytest.raises(SchemaError, match="binary"):
        s.validate()
    s = ds.subset(np.arange(10))
    s.unit_ids = np.array([s.unit_ids[0]] * 10)
    with pytest.raises(SchemaError, match="unique"):
        s.validate()
    s = ds.subset(np.arange(10))
    s.counts = s.counts.copy()
    s.counts[0] = 0
    with pytest.raises(SchemaError, match="positive"):
        s.validate()
