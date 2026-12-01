from ids import (
    exp_chunk_id,
    exp_record_id,
    knowledge_chunk_id,
    knowledge_record_id,
    slugify,
)


def test_slugify_preserves_cjk_and_normalizes_separators():
    assert slugify("加密卷 取证") == "加密卷-取证"
    assert slugify("  Stack  ROP  ") == "stack-rop"
    assert slugify("A+B") == "a-b"


def test_slugify_falls_back_to_sha1_prefix_for_symbols_only():
    fallback = slugify("!!!")
    assert len(fallback) == 12
    assert set(fallback) <= set("0123456789abcdef")


def test_exp_record_id_uses_challenge_and_name():
    assert exp_record_id("Pwn", "Stack ROP") == "exp:pwn:stack-rop"
    assert exp_record_id("Misc", "加密卷取证") == "exp:misc:加密卷取证"


def test_exp_chunk_id_keeps_record_id_and_suffixes():
    assert exp_chunk_id("exp:pwn:x", "record", -1) == "exp:pwn:x"
    assert exp_chunk_id("exp:pwn:x", "access", 0) == "exp:pwn:x:access-0"
    assert exp_chunk_id("exp:pwn:x", "fail", 2) == "exp:pwn:x:fail-2"


def test_knowledge_record_id_uses_file_stem():
    assert (
        knowledge_record_id("knowledge/pwn-stack-rop.md")
        == "knowledge:pwn-stack-rop"
    )
    assert (
        knowledge_record_id("knowledge/加密卷取证.md")
        == "knowledge:加密卷取证"
    )


def test_knowledge_chunk_id_adds_section_and_part():
    assert (
        knowledge_chunk_id("knowledge:pwn-stack-rop", "Stack ROP")
        == "knowledge:pwn-stack-rop:section-stack-rop"
    )
    assert (
        knowledge_chunk_id("knowledge:pwn-stack-rop", "Stack ROP", 2)
        == "knowledge:pwn-stack-rop:section-stack-rop:part-2"
    )
