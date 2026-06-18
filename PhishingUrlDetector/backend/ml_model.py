def predict(risk_score):

    if risk_score < 30:
        return "SAFE", risk_score
    elif risk_score < 70:
        return "SUSPICIOUS", risk_score
    else:
        return "PHISHING", risk_score