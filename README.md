# TwinGuard — Privacy-Preserving Digital Twins for Adaptive Email Threat Detection

> Full-stack implementation based on:  
> **Ayodele, T.O.** *TwinGuard: Privacy-Preserving Digital Twins for Adaptive Email Threat Detection.*  
> J. Cybersecur. Priv. 2025, 5, 91. https://doi.org/10.3390/jcp5040091

---

## Project Structure

```
twinGuard/
├── index.html          ← Frontend dashboard (open in browser directly)
├── app.py              ← Python Flask backend API
├── requirements.txt    ← Python dependencies
└── README.md
```

---

## Frontend (index.html)

Open `index.html` directly in any modern browser — **no build step required**.

**Features:**
- Animated falling-pattern cybersecurity background
- Live metrics dashboard (accuracy, precision, FPR, privacy budget)
- AI-powered email threat analyzer (uses Claude API for real analysis)
- Digital twin network visualisation (canvas animation)
- Live threat event feed with auto-refresh
- Performance comparison charts (Chart.js)
- Privacy-utility tradeoff visualisation
- Architecture overview and comparison table
- 5 built-in email samples (phishing, BEC, QR-phishing, malware, legitimate)

---

## Backend (app.py)

### Setup

```bash
pip install -r requirements.txt
python app.py
```

Server starts at `http://localhost:5000`

### API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/analyze` | Analyze a single email |
| GET | `/api/metrics` | System performance metrics |
| GET | `/api/feed` | Live threat event feed |
| GET | `/api/network` | Federated twin topology |
| GET | `/api/privacy` | Privacy budget statistics |
| GET | `/api/benchmark` | Model comparison data |
| POST | `/api/simulate/batch` | Batch simulation (up to 1000 emails) |

### Analyze Email — Example

```bash
curl -X POST http://localhost:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "from": "ceo@company-secure.biz",
    "subject": "URGENT: Wire Transfer Required",
    "body": "Hi, I need you to process an urgent wire transfer immediately...",
    "twin_id": "TW-01"
  }'
```

**Response:**
```json
{
  "verdict": "CONFIRMED_THREAT",
  "action": "BLOCKED",
  "confidence": 91,
  "threat_type": "Business Email Compromise (BEC)",
  "risk_score": 82,
  "bert_score": 75,
  "lstm_score": 65,
  "behavioral_deviation": 80,
  "indicators": ["Urgency language detected", "Sender domain anomaly", "Escalating urgency structure"],
  "twin_analysis": "Digital twin flagged significant deviation from user behavioural baseline...",
  "privacy_budget_used": 0.3,
  "twin_id": "TW-01",
  "timestamp": "2025-04-22T10:30:00"
}
```

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────┐
│                  TwinGuard System                    │
│                                                      │
│  ┌──────────────┐     ┌──────────────────────────┐  │
│  │  Email Input │────▶│  BERT Semantic Encoder   │  │
│  └──────────────┘     │  (Subject, Body, Headers)│  │
│                        └──────────────┬───────────┘  │
│                                       │              │
│                        ┌──────────────▼───────────┐  │
│                        │  LSTM Temporal Analyzer   │  │
│                        │  (Sequence, Metadata)     │  │
│                        └──────────────┬───────────┘  │
│                                       │              │
│  ┌──────────────┐     ┌──────────────▼───────────┐  │
│  │  Digital     │────▶│  Behavioural Comparison   │  │
│  │  Twin Model  │     │  (Anomaly Detection)      │  │
│  └──────────────┘     └──────────────┬───────────┘  │
│                                       │              │
│  ┌──────────────────────────────────▼──────────┐   │
│  │  Differential Privacy (ε ≤ 1.2, Gaussian)   │   │
│  └──────────────────────────────────┬──────────┘   │
│                                      │              │
│  ┌──────────────┐    ┌──────────────▼───────────┐  │
│  │  Federated   │◀──▶│  Verdict Engine           │  │
│  │  Aggregator  │    │  BLOCKED/SANDBOXED/        │  │
│  │  (SMPC)      │    │  QUARANTINED/DELIVERED    │  │
│  └──────────────┘    └───────────────────────────┘  │
└─────────────────────────────────────────────────────┘
```

---

## Key Performance Metrics (from paper)

| Metric | TwinGuard | Signature-Based | Behavioural |
|--------|-----------|-----------------|-------------|
| Accuracy | **98.1%** | 84.7% | 91.3% |
| Precision | **97.2%** | 82.5% | 89.4% |
| Recall | **96.8%** | 79.1% | 90.1% |
| FPR | **3.1%** | 9.8% | 6.7% |
| Privacy Loss ε | **≤ 1.2** | N/A | N/A |

---

## Privacy Technologies

- **Differential Privacy**: Gaussian mechanism, ε ≤ 1.2, δ = 10⁻⁵
- **Federated Learning**: TensorFlow Federated (in production)
- **Secure Multi-Party Computation**: PySyft (in production)
- **k-Anonymity**: k ≥ 5 for all aggregated outputs
- **Compliance**: GDPR, UK-GDPR (Art. 25), CCPA

---

## Citation

```bibtex
@article{ayodele2025twinguard,
  title={TwinGuard: Privacy-Preserving Digital Twins for Adaptive Email Threat Detection},
  author={Ayodele, Taiwo Oladipupo},
  journal={Journal of Cybersecurity and Privacy},
  volume={5},
  number={4},
  pages={91},
  year={2025},
  publisher={MDPI},
  doi={10.3390/jcp5040091}
}
```
