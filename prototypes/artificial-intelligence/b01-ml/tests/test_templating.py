import re

from hypothesis import given, settings, strategies as st

from veritrace_b01.templating import MAX_MESSAGE_CHARS, block_ids, event_key, mask_message


def test_known_masks():
    assert mask_message("Receiving block blk_-1234567890123 src: /10.0.0.5:40000 dest: /10.0.0.6:50010") == \
        "Receiving block <BLK> src: <IP> dest: <IP>"
    assert mask_message("PacketResponder 1 for block blk_9876543210 terminating") == \
        "PacketResponder <*> for block <BLK> terminating"
    assert mask_message("BLOCK* NameSystem.allocateBlock: /mnt/hadoop/mapred/system/job_1/job.jar. blk_-1") == \
        "BLOCK* NameSystem.allocateBlock: <PATH> <BLK>"
    assert mask_message("value 0xdeadbeef at 12 13 14") == "value <HEX> at <*>"
    assert mask_message("plain words without variables") == "plain words without variables"


def test_event_key_has_no_block_identifier():
    k = event_key("dfs.X", "INFO", "Deleting block blk_123 file /x/blk_123")
    assert "blk_1" not in k and k.startswith("dfs.X|INFO|")


def test_block_ids_distinct_in_order():
    assert block_ids("a blk_2 b blk_-1 c blk_2") == ["blk_2", "blk_-1"]
    assert block_ids("nothing here") == []


def test_long_message_bounded():
    assert len(mask_message("a " * MAX_MESSAGE_CHARS)) <= MAX_MESSAGE_CHARS


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=200))
def test_property_no_digits_outside_placeholders(s):
    out = mask_message(s)
    for tok in out.split(" "):
        if not (tok.startswith("<") and tok.endswith(">")):
            assert not any(c.isdigit() for c in tok)
    assert mask_message(s) == out  # deterministic


@settings(max_examples=200, deadline=None)
@given(st.integers(min_value=-10**18, max_value=10**18), st.integers(min_value=-10**18, max_value=10**18))
def test_property_identifiers_do_not_change_key(a, b):
    assert event_key("c", "INFO", f"Received block blk_{a} of size {abs(a)}") == \
        event_key("c", "INFO", f"Received block blk_{b} of size {abs(b)}")


def test_rejects_non_string():
    import pytest
    with pytest.raises(TypeError):
        mask_message(None)
