
import math


# Risk scoring weights

WEIGHTS = {
    "technical_severity": 0.30,
    "exploitability": 0.25,
    "potential_impact": 0.20,
    "exposure": 0.15,
    "business_impact": 0.10
}


# STEP 1: Validate individual factor scores

def validate_factor(value, name):

    if value is None:
        return None

    if type(value) not in (int, float):
        raise ValueError(
            f"Invalid score type: {name}"
        )

    if not math.isfinite(value):
        raise ValueError(
            f"Invalid numeric value: {name}"
        )

    if not 0 <= value <= 10:
        raise ValueError(
            f"Score outside 0-10: {name}"
        )

    return float(value)


# STEP 2: Calculate weighted risk score

def calculate_risk_score(factors):

    weighted_total = 0
    available_weight = 0

    for factor, weight in WEIGHTS.items():

        value = validate_factor(
            factors.get(factor),
            factor
        )

        if value is not None:

            weighted_total += value * weight

            available_weight += weight

    if available_weight == 0:
        return None

    return weighted_total / available_weight


# STEP 3: Normalize score to 0-100

def normalize_score(risk_score):

    if risk_score is None:
        return None

    return round(risk_score * 10, 2)


# STEP 4: Assign priority level

def assign_priority(score):

    if score is None:
        return "Unassessed"

    if score >= 90:
        return "Critical"

    if score >= 70:
        return "High"

    if score >= 40:
        return "Medium"

    if score > 0:
        return "Low"

    return "Informational"


# STEP 5: Assign remediation urgency

def assign_urgency(priority):

    urgency = {
        "Critical": "Immediate remediation",
        "High": "Urgent remediation",
        "Medium": "Planned remediation",
        "Low": "Routine remediation",
        "Informational": "Review and monitor",
        "Unassessed": "Further assessment required"
    }

    return urgency[priority]


# STEP 6: Validate and calculate priorities

def calculate_priorities(
    priorities,
    business_context=None
):

    results = []
    seen_indexes = set()

    for item in priorities:

        index = int(item["index_number"])

        if index <= 0:
            raise ValueError("Invalid index number")

        if index in seen_indexes:
            raise ValueError(
                f"Duplicate vulnerability: {index}"
            )

        seen_indexes.add(index)

        factors = {}

        for factor in WEIGHTS:

            if factor not in item:
                raise ValueError(
                    f"Missing scoring factor: {factor}"
                )

            factors[factor] = validate_factor(
                item[factor],
                factor
            )

        # Do not invent business impact

        if not business_context:
            factors["business_impact"] = None

        risk_score = calculate_risk_score(factors)

        normalized = normalize_score(risk_score)

        priority = assign_priority(normalized)

        justification = item.get("justification")

        if not isinstance(justification, str):
            raise ValueError("Missing justification")

        if not justification.strip():
            raise ValueError("Empty justification")

        results.append({
            "index_number": str(item["index_number"]),
            "title": item["title"],
            "scoring_factors": factors,
            "risk_score": round(risk_score, 3)
                if risk_score is not None else None,
            "normalized_score": normalized,
            "priority_level": priority,
            "remediation_urgency": assign_urgency(
                priority
            ),
            "justification": justification
        })

    # STEP 7: Sort vulnerabilities

    def sorting_key(item):

        score = item["normalized_score"]

        exploitability = item[
            "scoring_factors"
        ]["exploitability"]

        impact = item[
            "scoring_factors"
        ]["potential_impact"]

        return (
            -(score if score is not None else -1),
            -(exploitability
              if exploitability is not None else -1),
            -(impact if impact is not None else -1),
            int(item["index_number"])
        )

    results.sort(key=sorting_key)

    # STEP 8: Assign final ranks

    for rank, item in enumerate(results, start=1):

        item["rank"] = rank

    return results
