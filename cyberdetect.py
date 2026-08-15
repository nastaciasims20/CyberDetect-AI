import subprocess


def ask_local_ai(prompt):
    """
    Send a prompt to the locally running Qwen AI model
    through Ollama and return the AI response.
    """

    result = subprocess.run(
        [
            "/usr/local/bin/ollama",
            "run",
            "qwen2.5:7b",
            prompt
        ],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        return "AI analysis could not be completed."

    return result.stdout.strip()


def cyberdetect_ai(user_input, analysis_type="auto"):
    """
    CyberDetect AI
    Complete cybersecurity threat-analysis function.

    Parameters:
        user_input (str):
            Content the user wants CyberDetect to analyze.

        analysis_type (str):
            "auto", "email", "url", "text", "code", or "log"

    Returns:
        dict containing:
            - threat_detected
            - threat_category
            - risk_score
            - risk_level
            - confidence
            - indicators
            - explanation
            - recommended_action
            - analysis_type
    """

    import re

    # ---------------------------------------------------------
    # 1. VALIDATE INPUT
    # ---------------------------------------------------------

    if not isinstance(user_input, str):
        raise TypeError("CyberDetect input must be text.")

    user_input = user_input.strip()

    if not user_input:
        return {
            "threat_detected": False,
            "threat_category": "Invalid Input",
            "risk_score": 0,
            "risk_level": "LOW",
            "confidence": 0,
            "indicators": [],
            "explanation": "No content was provided for analysis.",
            "recommended_action": "Enter content and try again.",
            "analysis_type": analysis_type
        }

    # ---------------------------------------------------------
    # 2. NORMALIZE CONTENT
    # ---------------------------------------------------------

    text = user_input.lower()

    # ---------------------------------------------------------
    # 3. DETECTION DATABASE
    # ---------------------------------------------------------

    phishing_patterns = [
        "verify your account",
        "verify your identity",
        "confirm your account",
        "account suspended",
        "account locked",
        "account will be closed",
        "click here",
        "click the link",
        "login immediately",
        "sign in immediately",
        "reset your password",
        "confirm your password",
        "update your payment",
        "payment failed",
        "unusual activity",
        "suspicious activity"
    ]

    credential_patterns = [
        "password",
        "username",
        "login credentials",
        "credentials",
        "security code",
        "verification code",
        "one-time password",
        "otp",
        "pin"
    ]

    urgency_patterns = [
        "urgent",
        "immediately",
        "act now",
        "right now",
        "within 24 hours",
        "within 48 hours",
        "last warning",
        "final warning",
        "expires today",
        "failure to respond"
    ]

    financial_patterns = [
        "bank account",
        "credit card",
        "debit card",
        "wire transfer",
        "payment",
        "invoice",
        "refund",
        "bitcoin",
        "cryptocurrency",
        "gift card"
    ]

    malware_patterns = [
        "powershell",
        "cmd.exe",
        "rundll32",
        "regsvr32",
        "mshta",
        "wscript",
        "cscript",
        "download and execute",
        "payload",
        "reverse shell",
        "keylogger"
    ]

    suspicious_code_patterns = [
        "subprocess",
        "os.system",
        "eval(",
        "exec(",
        "base64",
        "socket",
        "requests.get",
        "requests.post",
        "urllib",
        "powershell"
    ]

    brute_force_patterns = [
        "failed login",
        "failed authentication",
        "authentication failure",
        "multiple login attempts",
        "too many login attempts",
        "invalid password",
        "brute force"
    ]

    data_exfiltration_patterns = [
        "upload data",
        "send data",
        "exfiltrate",
        "download database",
        "steal credentials",
        "send credentials",
        "copy sensitive data"
    ]

    # ---------------------------------------------------------
    # 4. SCORE EACH INDICATOR
    # ---------------------------------------------------------

    indicators = []
    category_scores = {}

    def detect_patterns(patterns, category, points):
        matches = []

        for pattern in patterns:
            if pattern in text:
                matches.append(pattern)

        if matches:
            category_scores[category] = (
                category_scores.get(category, 0) + points * len(matches)
            )

            for match in matches:
                indicators.append({
                    "category": category,
                    "indicator": match,
                    "severity": points
                })

    detect_patterns(
        phishing_patterns,
        "Phishing",
        12
    )

    detect_patterns(
        credential_patterns,
        "Credential Theft",
        15
    )

    detect_patterns(
        urgency_patterns,
        "Social Engineering",
        10
    )

    detect_patterns(
        financial_patterns,
        "Financial Fraud",
        12
    )

    detect_patterns(
        malware_patterns,
        "Malware",
        20
    )

    detect_patterns(
        suspicious_code_patterns,
        "Malicious Code",
        18
    )

    detect_patterns(
        brute_force_patterns,
        "Brute Force",
        15
    )

    detect_patterns(
        data_exfiltration_patterns,
        "Data Exfiltration",
        20
    )

    # ---------------------------------------------------------
    # 5. URL ANALYSIS
    # ---------------------------------------------------------

    urls = re.findall(
        r"https?://[^\s]+",
        user_input
    )

    for url in urls:

        url_lower = url.lower()

        # HTTP instead of HTTPS
        if url_lower.startswith("http://"):
            indicators.append({
                "category": "Suspicious URL",
                "indicator": "URL uses HTTP instead of HTTPS",
                "severity": 10
            })

            category_scores["Suspicious URL"] = (
                category_scores.get("Suspicious URL", 0) + 10
            )

        # IP address used as domain
        if re.search(
            r"https?://\d{1,3}(?:\.\d{1,3}){3}",
            url_lower
        ):
            indicators.append({
                "category": "Suspicious URL",
                "indicator": "URL uses an IP address",
                "severity": 20
            })

            category_scores["Suspicious URL"] = (
                category_scores.get("Suspicious URL", 0) + 20
            )

        # Excessively long URL
        if len(url) > 120:
            indicators.append({
                "category": "Suspicious URL",
                "indicator": "Unusually long URL",
                "severity": 10
            })

            category_scores["Suspicious URL"] = (
                category_scores.get("Suspicious URL", 0) + 10
            )

        # @ symbol can obscure destination
        if "@" in url:
            indicators.append({
                "category": "Suspicious URL",
                "indicator": "URL contains '@' character",
                "severity": 15
            })

            category_scores["Suspicious URL"] = (
                category_scores.get("Suspicious URL", 0) + 15
            )

    # ---------------------------------------------------------
    # 6. DETECT EMAIL CHARACTERISTICS
    # ---------------------------------------------------------

    email_detected = bool(
        re.search(
            r"[\w\.-]+@[\w\.-]+\.\w+",
            user_input
        )
    )

    if email_detected:
        analysis_type = "email"

    # ---------------------------------------------------------
    # 7. DETECT CODE CHARACTERISTICS
    # ---------------------------------------------------------

    code_detected = any(
        pattern in text
        for pattern in [
            "def ",
            "import ",
            "function ",
            "const ",
            "var ",
            "let ",
            "{",
            "};",
            "python",
            "powershell"
        ]
    )

    if code_detected and analysis_type == "auto":
        analysis_type = "code"

    # ---------------------------------------------------------
    # 8. DETECT LOG CHARACTERISTICS
    # ---------------------------------------------------------

    log_detected = any(
        pattern in text
        for pattern in [
            "failed login",
            "authentication failure",
            "error:",
            "warning:",
            "event id",
            "timestamp",
            "ip address"
        ]
    )

    if log_detected and analysis_type == "auto":
        analysis_type = "log"

    # ---------------------------------------------------------
    # 9. DETERMINE PRIMARY THREAT
    # ---------------------------------------------------------

    if category_scores:

        primary_category = max(
            category_scores,
            key=category_scores.get
        )

    else:
        primary_category = "No Obvious Threat Detected"

    # ---------------------------------------------------------
    # 10. CALCULATE RISK SCORE
    # ---------------------------------------------------------

    risk_score = sum(
        item["severity"]
        for item in indicators
    )

    # Extra risk for multiple different categories
    if len(category_scores) >= 3:
        risk_score += 10

    if len(category_scores) >= 5:
        risk_score += 10

    # Cap score at 100
    risk_score = min(risk_score, 100)

    # ---------------------------------------------------------
    # 11. DETERMINE RISK LEVEL
    # ---------------------------------------------------------

    if risk_score >= 80:
        risk_level = "CRITICAL"

    elif risk_score >= 60:
        risk_level = "HIGH"

    elif risk_score >= 30:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    # ---------------------------------------------------------
    # 12. DETERMINE WHETHER A THREAT EXISTS
    # ---------------------------------------------------------

    threat_detected = risk_score >= 30

    # ---------------------------------------------------------
    # 13. ESTIMATE CONFIDENCE
    # ---------------------------------------------------------

    if not indicators:
        confidence = 35

    elif len(indicators) == 1:
        confidence = 65

    elif len(indicators) <= 3:
        confidence = 80

    elif len(indicators) <= 6:
        confidence = 90

    else:
        confidence = 95

    # ---------------------------------------------------------
    # 14. GENERATE EXPLANATION
    # ---------------------------------------------------------

    if threat_detected:

        explanation = (
            f"CyberDetect identified {len(indicators)} "
            f"potential security indicator(s). "
            f"The primary detected threat category is "
            f"{primary_category}. "
            f"The content received a risk score of "
            f"{risk_score}/100 and was classified as "
            f"{risk_level} risk."
        )

    else:

        explanation = (
            "CyberDetect did not identify enough known "
            "threat indicators to classify this content "
            "as an apparent cybersecurity threat."
        )

    # ---------------------------------------------------------
    # 15. GENERATE RECOMMENDATION
    # ---------------------------------------------------------

    if risk_level == "CRITICAL":

        recommended_action = (
            "Do not interact with this content. "
            "Do not click links, open attachments, "
            "execute code, or provide credentials. "
            "Report the content to your security team "
            "and investigate the source."
        )

    elif risk_level == "HIGH":

        recommended_action = (
            "Avoid interacting with the content. "
            "Do not provide credentials or financial "
            "information. Verify the source through "
            "an independent trusted method before "
            "taking any action."
        )

    elif risk_level == "MEDIUM":

        recommended_action = (
            "Proceed with caution. Verify the sender, "
            "website, or source before clicking links, "
            "opening files, or providing information."
        )

    else:

        recommended_action = (
            "No significant threat indicators were "
            "detected. Continue following normal "
            "cybersecurity best practices."
        )

    # ---------------------------------------------------------
    # 16. FORMAT INDICATORS FOR THE USER
    # ---------------------------------------------------------

    formatted_indicators = []

    for indicator in indicators:

        formatted_indicators.append(
            f"{indicator['category']}: "
            f"{indicator['indicator']}"
        )

    # ---------------------------------------------------------
    # 17. RETURN COMPLETE ANALYSIS
    # ---------------------------------------------------------

    return {
        "application": "CyberDetect AI",
        "analysis_type": analysis_type,
        "threat_detected": threat_detected,
        "threat_category": primary_category,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence": f"{confidence}%",
        "indicators": formatted_indicators,
        "indicator_count": len(indicators),
        "category_scores": category_scores,
        "explanation": explanation,
        "recommended_action": recommended_action
    }


result = cyberdetect_ai(
    "URGENT! Your account has been suspended. "
    "Click here immediately to verify your password: "
    "http://example.com/login"
)

print(result)
ai_response = ask_local_ai(
    "Analyze this cybersecurity message briefly: "
    "URGENT! Your account has been suspended. "
    "Click here to verify your password."
)

print("\nAI RESPONSE:")
print(ai_response)