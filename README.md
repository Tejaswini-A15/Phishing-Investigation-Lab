# Phishing Investigation Lab

## Project Overview

This project documents a phishing email investigation workflow focused
on identifying potential indicators of compromise (IOCs) and supporting
threat identification and incident analysis.

The investigation activities covered suspicious email review,
email-header analysis, sender-information assessment, and embedded-URL
analysis.

## Objectives

-   Examine suspicious phishing emails.
-   Review email headers and sender information for potential warning
    signs.
-   Analyse embedded URLs for phishing indicators.
-   Document investigation observations to support threat identification
    and incident analysis.

## Investigation Activities

### 1. Suspicious Email Review

Review the suspicious email's content and available metadata. Record the
reasons the message was selected for investigation.

### 2. Email Header Analysis

Examine available header fields and document relevant observations about
the sender and message-routing information.

### 3. Sender Information Analysis

Review the displayed sender and available sender-related information for
inconsistencies or other potential phishing indicators.

### 4. Embedded URL Analysis

Identify URLs contained in the email and assess them using safe,
non-interactive analysis methods. Do not open suspicious links directly
or enter credentials.

### 5. Findings and Documentation

Record the evidence reviewed, observations, potential indicators of
compromise, and investigation conclusion. Distinguish confirmed
observations from items that require further verification.

## Technologies and Skills

-   Email Header Analysis
-   URL Analysis
-   Phishing Detection
-   Threat Investigation
-   Indicator of Compromise (IOC) identification

## Suggested Repository Structure

``` text
Phishing-Investigation-Lab/
├── README.md
├── reports/
│   └── investigation-report-template.md
└── evidence/
    └── README.md
```

Add only sanitized, non-sensitive evidence that you are permitted to
share. Do not upload real personal email addresses, credentials, private
messages, live malicious links, or confidential headers.

## Investigation Report Template

For each investigation, document:

-   **Case ID:**
-   **Date of analysis:**
-   **Email subject:**
-   **Displayed sender:**
-   **Header observations:**
-   **Sender-information observations:**
-   **Embedded URL observations:**
-   **Potential IOCs:**
-   **Assessment:** Suspicious / Benign / Inconclusive
-   **Rationale:**
-   **Recommended next steps:**

Do not label an email as malicious unless the available evidence
supports that conclusion.

## Disclaimer

This repository is intended for educational and defensive cybersecurity
learning. Analyse only emails and evidence you are authorised to
examine. Use safe analysis methods and avoid interacting with suspicious
links or attachments.
