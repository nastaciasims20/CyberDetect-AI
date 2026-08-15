# CyberDetect AI

## AI-Powered Cybersecurity Threat Detection

CyberDetect AI is an AI-powered cybersecurity threat detection application designed to analyze potentially suspicious digital content and identify possible security threats.

The application combines rule-based cybersecurity analysis with a locally hosted AI model to provide threat detection, risk assessment, security indicators, explanations, and recommended actions.

**Status: In Development**

## Features

- Threat detection and risk assessment
- Risk score from 0–100
- Threat severity classification
- Threat category identification
- Security indicator detection
- AI-generated cybersecurity analysis
- Recommended security actions
- Multiple analysis types
- Web-based interface
- Local AI processing

## Technology Stack

- Python
- Streamlit
- Ollama
- Qwen 2.5 7B
- Git & GitHub

## How It Works

CyberDetect AI uses two layers of analysis.

### Rule-Based Detection

The Python detection engine analyzes submitted content for potential security indicators, including:

- Phishing language
- Credential theft attempts
- Social engineering tactics
- Suspicious URLs
- Urgency-based manipulation

The system calculates a risk score and determines the potential threat level.

### AI-Powered Analysis

CyberDetect AI uses a locally running Qwen 2.5 7B model through Ollama to provide additional cybersecurity analysis.

The AI analyzes the submitted content and provides:

- Potential threat identification
- Suspicious indicators
- Security recommendations
- Threat severity assessment

## Privacy

The AI model runs locally through Ollama and does not require a paid AI API.

## Project Structure

```text
CyberDetect-AI/
├── app.py
├── cyberdetect.py
└── README.md
Current Development

CyberDetect AI is an ongoing portfolio project.

Planned improvements include:

Enhanced cybersecurity detection rules
Additional analysis modes
Improved user interface
Analysis history
Additional security indicators
Improved AI response formatting
Expanded testing
Additional cybersecurity features

Purpose

This project was created as a portfolio application to demonstrate skills in:

Python development
Artificial intelligence
Large language models
Cybersecurity
Application development
Git and GitHub
Streamlit
