from mythic_brain.intake import _domain_assessment, _metadata_for_file


def test_self_identifier_does_not_trigger_elf_reverse_engineering(tmp_path):
    source = tmp_path / "sample.py"
    source.write_text("self = True\nprint(self)\n", encoding="utf-8")
    metadata = _metadata_for_file(source, "sample.py")
    assert "reverse_engineering" not in metadata["content_domain_signals"]


def test_elf_term_still_triggers_reverse_engineering(tmp_path):
    source = tmp_path / "sample.py"
    source.write_text("ELF binary header analysis\n", encoding="utf-8")
    metadata = _metadata_for_file(source, "sample.py")
    assert metadata["content_domain_signals"]["reverse_engineering"] == ["elf"]


def test_itself_in_instructions_does_not_trigger_reverse_engineering():
    assessment = _domain_assessment("Review the supplied source itself.", [])
    assert all(
        item["domain"] != "reverse_engineering" for item in assessment["domains"]
    )
