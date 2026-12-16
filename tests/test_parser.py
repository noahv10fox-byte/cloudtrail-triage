import json

from cloudtrail_triage.parser import ParsedCloudTrail, merge, parse_text


def test_parse_records_document_array_single_and_invalid_records() -> None:
    document = json.dumps({"Records": [{"eventName": "A"}, {"eventName": "B"}, "bad"]})
    parsed = parse_text(document, source="records.json")
    assert [event.data["eventName"] for event in parsed.events] == ["A", "B"]
    assert [event.line for event in parsed.events] == [1, 2]
    assert parsed.malformed_lines[0][1] == 3

    array = json.dumps([{"eventName": "C"}, 5])
    parsed_array = parse_text(array, source="array.json")
    assert [event.data["eventName"] for event in parsed_array.events] == ["C"]
    assert len(parsed_array.malformed_lines) == 1

    single = parse_text('{"eventName": "D"}', source="single.json")
    assert single.events[0].line == 1

    bad_records = parse_text('{"Records": {}}', source="bad.json")
    assert bad_records.events == []
    assert bad_records.malformed_lines[0][0] == "bad.json"

    other_object = parse_text('{"hello": "world"}', source="other.json")
    assert other_object.events == []
    assert len(other_object.malformed_lines) == 1


def test_parse_ndjson_mixed_lines_and_merge() -> None:
    text = "\n".join(
        [
            "",
            '{"eventName": "One", "eventSource": "iam.amazonaws.com"}',
            "broken",
            '{"Records": [{"eventName": "Two"}, {"eventName": "Three"}]}',
            '[{"eventName": "Four"}, 1]',
            "12",
        ]
    )
    parsed = parse_text(text, source="events.jsonl")
    assert [event.data["eventName"] for event in parsed.events] == ["One", "Two", "Three", "Four"]
    assert [item[1] for item in parsed.malformed_lines] == [3, 5, 6]
    target = ParsedCloudTrail()
    merge(target, parsed)
    merge(target, parse_text("", source="empty"))
    assert len(target.events) == 4
    assert len(target.malformed_lines) == 3


def test_empty_and_malformed_whole_document_use_ndjson() -> None:
    assert parse_text("   \n").events == []
    parsed = parse_text('{"eventName": "Ok"}\n{"broken"\n', source="mixed")
    assert len(parsed.events) == 1
    assert parsed.malformed_lines[0][1] == 2
