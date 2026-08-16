import os
import re
import shutil
import subprocess

# Prefer requests when available.
# Streamlit Cloud supports requests, but the fallback keeps
# the application usable in environments where it isn't installed.
try:
    import requests  # type: ignore
except ImportError:
    requests = None


def analyze_text_with_gemini(prompt):
    """
    Uses GEMINI_API_KEY from Streamlit Secrets (if streamlit is available),
    otherwise falls back to GOOGLE_API_KEY environment variable.
    """
    if not isinstance(prompt, str):
        return "AI analysis is unavailable because the input is not text."

    api_key = ""
    try:
        import streamlit as st  # type: ignore
        api_key = st.secrets.get("GEMINI_API_KEY", "")
    except Exception:
        # streamlit not available or no secret configured
        pass

    # Fall back to local environment variable.
    if not api_key:
        api_key = os.getenv("GOOGLE_API_KEY", "")

    if not api_key:
        return (
            "AI analysis is unavailable because the "
            "Gemini API key has not been configured."
        )

    if requests is None:
        return (
            "AI analysis is unavailable because the "
            "requests package is not installed."
        )

    url = (
        "https://generativelanguage.googleapis.com/"
        "v1beta/models/gemini-3.6-flash:generateContent"
    )

    payload = {
        "contents": [
            {
                "parts": [
                    {"text": prompt}
                ]
            }
        ]
    }

    try:
        response = requests.post(
            url,
            params={"key": api_key},
            json=payload,
            timeout=60,
        )

        if response.status_code != 200:
            try:
                error_data = response.json()
                error_message = (
                    error_data.get("error", {}).get("message", "")
                )
            except Exception:
                error_message = ""

            if error_message:
                return (
                    "AI analysis could not be completed: "
                    f"{error_message}"
                )

            return (
                "AI analysis could not be completed. "
                f"Gemini returned HTTP {response.status_code}."
            )

        data = response.json()
        candidates = data.get("candidates", [])

        if not candidates:
            return (
                "AI analysis could not be completed "
                "because Gemini returned no candidates."
            )

        content = candidates[0].get("content", {})
        parts = content.get("parts", [])

        if not parts:
            return (
                "AI analysis could not be completed "
                "because Gemini returned no content."
            )

        text = parts[0].get("text", "")

        if not text:
            return (
                "AI analysis could not be completed "
                "because Gemini returned an empty response."
            )

        return text

    except requests.exceptions.Timeout:
        return "AI analysis timed out. Please try again."

    except requests.exceptions.RequestException as error:
        return (
            "AI analysis could not be completed: "
            f"{error}"
        )

    except (ValueError, KeyError, TypeError, IndexError) as error:
        return (
            "AI analysis returned an unexpected response: "
            f"{error}"
        )

    except Exception as error:
        return (
            "AI analysis could not be completed: "
            f"{error}"
        )


def ask_local_ai(prompt):
    """
    Try a local AI executable if one is installed.
    If not, fall back to Gemini or return a safe error message.
    """
    if not isinstance(prompt, str):
        return "AI analysis is unavailable because the input is not text."

    prompt = prompt.strip()
    if not prompt:
        return "AI analysis is unavailable because the input is empty."

    # Prefer Ollama when installed locally.
    ollama_path = shutil.which("ollama")
    if ollama_path:
        try:
            result = subprocess.run(
                ["ollama", "run", "llama3.2", prompt],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
            if result.stderr.strip():
                return (
                    "Local AI could not complete the request: "
                    f"{result.stderr.strip()}"
                )
        except subprocess.TimeoutExpired:
            return "Local AI timed out while analyzing the content."
        except FileNotFoundError:
            pass

    # Fallback to Gemini if no local runtime is available or it fails.
    return analyze_text_with_gemini(prompt)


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
            "analysis_type": analysis_type,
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
        "suspicious activity",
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
        "pin",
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
        "failure to respond",
    ]

    financial_patterns = [
        "credit card",
        "debit card",
        "wire transfer",
        "payment",
        "invoice",
        "refund",
        "bitcoin",
        "cryptocurrency",
        "gift card",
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
        "keylogger",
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
        "powershell",
    ]

    brute_force_patterns = [
        "failed login",
        "failed authentication",
        "authentication failure",
        "multiple login attempts",
        "too many login attempts",
        "invalid password",
        "brute force",
    ]

    data_exfiltration_patterns = [
        "upload data",
        "send data",
        "exfiltrate",
        "download database",
        "steal credentials",
        "send credentials",
        "copy sensitive data",
    ]

    # ---------------------------------------------------------
    # 4. SCORE EACH INDICATOR
    # ---------------------------------------------------------

    indicators = []
    category_scores = {}

    def detect_patterns(patterns, category, points):
        matches = [pattern for pattern in patterns if pattern in text]

        if matches:
            category_scores[category] = (
                category_scores.get(category, 0) + points * len(matches)
            )

            for match in matches:
                indicators.append(
                    {
                        "category": category,
                        "indicator": match,
                        "severity": points,
                    }
                )

    detect_patterns(phishing_patterns, "Phishing", 12)
    detect_patterns(credential_patterns, "Credential Theft", 15)
    detect_patterns(urgency_patterns, "Social Engineering", 10)
    detect_patterns(financial_patterns, "Financial Fraud", 12)
    detect_patterns(malware_patterns, "Malware", 20)
    detect_patterns(suspicious_code_patterns, "Malicious Code", 18)
    detect_patterns(brute_force_patterns, "Brute Force", 15)
    detect_patterns(data_exfiltration_patterns, "Data Exfiltration", 20)

    # ---------------------------------------------------------
    # 5. URL ANALYSIS
    # ---------------------------------------------------------

    urls = re.findall(r"https?://[^\s]+", user_input)

    for url in urls:
        url_lower = url.lower()

        if url_lower.startswith("http://"):
            indicators.append(
                {
                    "category": "Suspicious URL",
                    "indicator": "URL uses HTTP instead of HTTPS",
                    "severity": 10,
                }
            )
            category_scores["Suspicious URL"] = (
                category_scores.get("Suspicious URL", 0) + 10
            )

        if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", url_lower):
            indicators.append(
                {
                    "category": "Suspicious URL",
                    "indicator": "URL uses an IP address",
                    "severity": 20,
                }
            )
            category_scores["Suspicious URL"] = (
                category_scores.get("Suspicious URL", 0) + 20
            )

        if len(url) > 120:
            indicators.append(
                {
                    "category": "Suspicious URL",
                    "indicator": "Unusually long URL",
                    "severity": 10,
                }
            )
            category_scores["Suspicious URL"] = (
                category_scores.get("Suspicious URL", 0) + 10
            )

        if "@" in url:
            indicators.append(
                {
                    "category": "Suspicious URL",
                    "indicator": "URL contains '@' character",
                    "severity": 15,
                }
            )
            category_scores["Suspicious URL"] = (
                category_scores.get("Suspicious URL", 0) + 15
            )

    # ---------------------------------------------------------
    # 6. DETECT EMAIL CHARACTERISTICS
    # ---------------------------------------------------------

    email_detected = bool(re.search(r"[\w\.-]+@[\w\.-]+\.\w+", user_input))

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
            "powershell",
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
            "ip address",
        ]
    )

    if log_detected and analysis_type == "auto":
        analysis_type = "log"

    # ---------------------------------------------------------
    # 9. DETERMINE PRIMARY THREAT
    # ---------------------------------------------------------

    if category_scores:
        primary_category = max(category_scores, key=category_scores.get)
    else:
        primary_category = "No Obvious Threat Detected"

    # ---------------------------------------------------------
    # 10. CALCULATE RISK SCORE
    # ---------------------------------------------------------

    risk_score = sum(item["severity"] for item in indicators)

    if len(category_scores) >= 3:
        risk_score += 10
    if len(category_scores) >= 5:
        risk_score += 10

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
            f"CyberDetect identified {len(indicators)} potential security "
            f"indicator(s). The primary detected threat category is "
            f"{primary_category}. The content received a risk score of "
            f"{risk_score}/100 and was classified as {risk_level} risk."
        )
    else:
        explanation = (
            "CyberDetect did not identify enough known threat indicators to "
            "classify this content as an apparent cybersecurity threat."
        )

    # ---------------------------------------------------------
    # 15. GENERATE RECOMMENDATION
    # ---------------------------------------------------------

    if risk_level == "CRITICAL":
        recommended_action = (
            "Do not interact with this content. Do not click links, open "
            "attachments, execute code, or provide credentials. Report the "
            "content to your security team and investigate the source."
        )
    elif risk_level == "HIGH":
        recommended_action = (
            "Avoid interacting with the content. Do not provide credentials or "
            "financial information. Verify the source through an independent "
            "trusted method before taking any action."
        )
    elif risk_level == "MEDIUM":
        recommended_action = (
            "Proceed with caution. Verify the sender, website, or source before "
            "clicking links, opening files, or providing information."
        )
    else:
        recommended_action = (
            "No significant threat indicators were detected. Continue following "
            "normal cybersecurity best practices."
        )

    # ---------------------------------------------------------
    # 16. FORMAT INDICATORS FOR THE USER
    # ---------------------------------------------------------

    formatted_indicators = [
        f"{indicator['category']}: {indicator['indicator']}" for indicator in indicators
    ]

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
        "recommended_action": recommended_action,
    }
