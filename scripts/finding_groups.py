
import re


def detect_finding_groups(content):
    groups = {}
    current = None
    headings = []

    for block in content:
        text = str(block.get("text", "")).strip()

        match = re.fullmatch(
            r"(\d{1,3})\s*[.)]\s*([A-Za-z][^\n]{1,200})",
            text
        )

        if match:
            number = int(match.group(1))
            title = match.group(2).strip().rstrip(":")

            is_section = re.search(
                r"^(critical|high|medium|low|informational)\s+(priority\s+)?findings?$",
                title,
                re.I
            )

            if not is_section:
                headings.append(number)
                current = str(number).zfill(3)

                if current in groups:
                    return {}

                groups[current] = {
                    "title": title,
                    "blocks": [],
                    "pages": set()
                }

        if current is not None:
            groups[current]["blocks"].append(block)
            groups[current]["pages"].add(
                block.get("page_idx", 0) + 1
            )

    if len(headings) < 2:
        return {}

    if headings != list(range(1, len(headings) + 1)):
        return {}

    for group in groups.values():
        group["pages"] = sorted(group["pages"])

    return groups


if __name__ == "__main__":
    import json
    from pathlib import Path

    root = Path("outputs/reports/report_af213d99f3cd")
    files = list((root / "parsed").rglob("*content_list.json"))

    assert len(files) == 1, "Expected one parsed report"

    content = json.loads(
        files[0].read_text(encoding="utf-8")
    )

    groups = detect_finding_groups(content)

    print("Detected source findings:", len(groups))

    for index, group in groups.items():
        print(index, "|", group["title"], "| Pages:", group["pages"])

    assert len(groups) == 18, "Finding coverage mismatch"

    print("[PASS] Finding-based grouping verified")
