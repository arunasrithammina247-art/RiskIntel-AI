
import json
import re

from prompts.discovery_prompt import DISCOVERY_SYSTEM_PROMPT


def normalize_text(value):
    return " ".join(str(value).split()).casefold()


def block_text(block):
    return " ".join(
        str(block.get(key, ""))
        for key in (
            "text",
            "table_body",
            "table_caption",
            "img_caption",
            "img_footnote"
        )
    )


def discover_findings(content, client, model, options=None):

    if not content:
        raise ValueError("Empty parsed report")

    blocks = [
        {
            "block_id": index,
            "page": block.get("page_idx", 0) + 1,
            "type": block.get("type"),
            "content": block_text(block)
        }
        for index, block in enumerate(content)
    ]

    payload = json.dumps(blocks, ensure_ascii=False)

    if len(payload) > 100000:
        raise ValueError(
            "Large unfamiliar report requires windowed discovery"
        )

    print("[CONFIG] Universal discovery enabled", flush=True)

    response = client.chat.completions.create(
        model=model,
        messages=[
            {
                "role": "system",
                "content": DISCOVERY_SYSTEM_PROMPT
            },
            {
                "role": "user",
                "content": payload
            }
        ],
        temperature=0.0,
        max_tokens=8000,
        **(options or {})
    )

    if response.choices[0].finish_reason != "stop":
        raise ValueError("Incomplete discovery response")

    raw = response.choices[0].message.content or ""

    raw = re.sub(r"^```(?:json)?\s*", "", raw.strip())
    raw = re.sub(r"\s*```$", "", raw)

    result = json.loads(raw)

    findings = result.get("findings")

    if not isinstance(findings, list):
        raise ValueError("Invalid discovery output")

    if result.get("requires_review") is not False:
        raise ValueError("Report requires manual review")

    if not findings:
        raise ValueError("No detailed findings discovered")

    groups = {}
    previous_end = -1

    for number, finding in enumerate(
        sorted(findings, key=lambda x: x["start_block"]),
        start=1
    ):

        start = finding["start_block"]
        end = finding["end_block"]

        if (
            type(start) is not int
            or type(end) is not int
            or not 0 <= start <= end < len(content)
        ):
            raise ValueError("Invalid source boundaries")

        if start <= previous_end:
            raise ValueError("Overlapping finding boundaries")

        if finding.get("complete") is not True:
            raise ValueError("Incomplete finding detected")

        confidence = finding.get("confidence", 0)

        if (
            type(confidence) not in (int, float)
            or not 0.85 <= confidence <= 1
        ):
            raise ValueError("Low-confidence finding")

        selected = content[start:end + 1]

        evidence = normalize_text(
            finding.get("evidence_quote") or ""
        )

        source_text = normalize_text(
            " ".join(block_text(b) for b in selected)
        )

        if not evidence or evidence not in source_text:
            raise ValueError("Source evidence mismatch")

        title = finding.get("title")

        if not isinstance(title, str) or not title.strip():
            raise ValueError("Missing source title")

        if normalize_text(title) not in source_text:
            raise ValueError("Source title mismatch")

        index = str(number).zfill(3)

        groups[index] = {
            "title": title,
            "source_id": finding.get("source_id"),
            "blocks": selected,
            "pages": sorted({
                b.get("page_idx", 0) + 1
                for b in selected
            }),
            "start_block": start,
            "end_block": end,
            "evidence_quote": finding["evidence_quote"],
            "confidence": confidence
        }

        previous_end = end

        print(
            f"[DISCOVERED] {index} | {title}",
            flush=True
        )

    print(
        f"[PASS] {len(groups)} evidence-linked findings discovered",
        flush=True
    )

    return groups
