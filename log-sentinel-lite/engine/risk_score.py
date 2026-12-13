def calculate_risk(failed_attempts, success_after_failure=False):
    score = failed_attempts * 15

    if success_after_failure:
        score += 50

    return min(score, 100)

def classify_risk(score):
    if score >= 90:
        return "Critical"

    elif score >= 60:
        return "High"

    elif score >= 30:
        return "Medium"

    else:
        return "Low"