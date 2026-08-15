import streamlit as st  # type: ignore
from cyberdetect import cyberdetect_ai, ask_local_ai
st.set_page_config(
    page_title="CyberDetect AI",
    page_icon="🛡️",
    layout="centered",
)


st.title("🛡️ CyberDetect AI")
st.subheader("AI-Powered Cybersecurity Threat Detection")

st.write(
    "Analyze suspicious emails, messages, URLs, code, and other "
    "digital content for potential cybersecurity threats."
)


analysis_type = st.selectbox(
    "What would you like to analyze?",
    [
        "Auto Detect",
        "Email",
        "URL",
        "Text / Message",
        "Code",
        "Security Log",
    ],
)


user_input = st.text_area(
    "Paste the content you want CyberDetect to analyze:",
    height=250,
    placeholder="Paste a suspicious email, URL, message, code, or security log here...",
)


if st.button("Analyze Threat", type="primary"):
    if not user_input.strip():
        st.warning("Please enter something to analyze.")
    else:
        if analysis_type == "Auto Detect":
            selected_type = "auto"
        elif analysis_type == "Text / Message":
            selected_type = "text"
        elif analysis_type == "Security Log":
            selected_type = "log"
        else:
            selected_type = analysis_type.lower()

        result = cyberdetect_ai(user_input, selected_type)

        ai_prompt = f"""
    You are CyberDetect AI, a cybersecurity analysis assistant.

    Analyze the following {selected_type} for potential cybersecurity threats.

    User-submitted content:
    {user_input}

    Explain:
    1. What the potential threat is.
    2. What indicators make it suspicious.
    3. What the user should do.
    4. How serious the threat appears to be.

    Be accurate, concise, and do not claim certainty when the evidence is insufficient.
    """

        ai_analysis = ask_local_ai(ai_prompt)

        st.divider()

        st.subheader("CyberDetect Analysis")

        # Risk level
        risk_level = result["risk_level"]

        if risk_level == "CRITICAL":
            st.error(f"🔴 Risk Level: {risk_level}")
        elif risk_level == "HIGH":
            st.error(f"🟠 Risk Level: {risk_level}")
        elif risk_level == "MEDIUM":
            st.warning(f"🟡 Risk Level: {risk_level}")
        else:
            st.success(f"🟢 Risk Level: {risk_level}")

        # Main results
        col1, col2, col3 = st.columns(3)

        with col1:
            st.metric(
                "Risk Score",
                f'{result["risk_score"]}/100'
            )

        with col2:
            st.metric(
                "Confidence",
                result["confidence"]
            )

        with col3:
            st.metric(
                "Indicators",
                result["indicator_count"]
            )

        st.write(
            f'**Threat Category:** '
            f'{result["threat_category"]}'
        )

        st.write(
            f'**Threat Detected:** '
            f'{"Yes" if result["threat_detected"] else "No"}'
        )

        st.subheader("Detected Indicators")

        if result["indicators"]:
            for indicator in result["indicators"]:
                st.write(f"⚠️ {indicator}")
        else:
            st.write("No known threat indicators were detected.")

        st.subheader("Rule-Based Analysis")

        st.info(result["explanation"])

        st.subheader("AI Analysis")

        st.write(ai_analysis)