<div align="center">

# 🛡️ AI-Assisted SOC + MITRE ATT&CK Mapping Engine

## 🧠 SOC Systems • Detection Engineering • Agentic Investigation

![Focus](https://img.shields.io/badge/Focus-Detection%20Engineering%20%7C%20ATT%26CK%20Mapping-blue?style=for-the-badge)
![Approach](https://img.shields.io/badge/Approach-Detection%20→%20Classification%20→%20Analysis-success?style=for-the-badge)
![Tech](https://img.shields.io/badge/Tech-Python%20%7C%20NLP%20%7C%20MITRE-black?style=for-the-badge)

</div>

<div align="center">
  <img src="images/demo.gif" width="900">
</div>

<p align="center"><em>Detection pipeline demonstrating ingestion → normalization → ATT&CK classification.</em></p>

---

## 🧠 Purpose

A multi-source detection engineering pipeline that ingests raw network telemetry and endpoint alerts, normalizes them into a consistent schema, and maps them to MITRE ATT&CK techniques using a three-stage hybrid scoring engine: TF-IDF candidate retrieval, embedding-based semantic reranking, and behavior-weighted rule scoring.

This is **Phase 2** of a multi-phase SOC system. Phase 1 used a simple keyword-to-technique lookup. This phase replaces that with a proper NLP-driven classification pipeline built around the full MITRE Enterprise ATT&CK dataset, with support for both Zeek network logs and Splunk-style endpoint alerts.

| Stage | Description |
|-------|-------------|
| Alert Analysis | Understanding and triaging security events |
| Detection Engineering | Mapping behavior to MITRE ATT&CK |
| Investigation | Correlating and enriching alerts |
| Decision Support | Recommending response actions |

---

## 🎯 Objective

The goal of this phase is to demonstrate:

- how raw Zeek network logs and Splunk alerts are normalized into a consistent ATT&CK-ready schema
- how TF-IDF retrieval efficiently narrows the candidate technique space across ~600 ATT&CK Enterprise techniques
- how embedding-based reranking (using `all-MiniLM-L6-v2`) surfaces semantically relevant techniques even when terminology doesn't match
- how behavior-weighted rule scoring adds protocol and context-specific signal on top of NLP scores
- how explainable, ranked output — with per-technique confidence scores and tactic-mapped response actions — supports downstream investigation

---

## 🛡️ Phase 2 — ATT&CK Mapping Engine

![Focus](https://img.shields.io/badge/Focus-Detection%20Engineering-green)

| Category | Details |
|----------|---------|
| Focus | Classification and structured detection |
| Role | Detection engineering pipeline |
| Output | Ranked ATT&CK techniques with per-score breakdown and response actions |

---

## 🧩 How the Mapping Pipeline Works

Each alert passes through a five-stage pipeline before producing output:

**Stage 1 — Ingestion & Normalization**

Two adapters handle different log sources:

- `ZeekAdapter` parses native Zeek ASCII logs (`conn.log`, `http.log`) with full `#fields`/`#types` header handling, converts epoch timestamps to ISO 8601, and applies heuristic severity scoring — for example, connections to SSH/RDP/SMB with nonzero bytes score as `medium`; HTTP responses serving `.exe`, `.ps1`, or `.dll` files score as `high`. Each record is normalized into a consistent alert schema with a `text_for_mapping` field built from title, description, IPs, ports, service, URI, and user-agent.

- `SplunkAdapter` normalizes Splunk CIM-style alerts, inferring event type from signature and command-line text (e.g. detecting encoded PowerShell, PsExec, LSASS access) and building a details string for downstream mapping.

**Stage 2 — Triage Scoring**

Before ATT&CK mapping, each alert is scored by `triage.py` using keyword-based signal against the normalized alert text:

| Signal | Score Added |
|--------|-------------|
| High/Critical severity field | +30 |
| Failed login / brute force | +20 |
| PowerShell / encoded command | +25 |
| LSASS / credential dump | +30 |
| Lateral movement / PsExec / WMIC | +25 |

Scores map to severity bands: ≥70 = critical, ≥45 = high, ≥20 = medium, <20 = low.

**Stage 3 — TF-IDF Candidate Retrieval**

Alert text is vectorized using a pre-built TF-IDF index (bigrams, L2-normalized) trained on the MITRE Enterprise ATT&CK technique corpus. Cosine similarity returns the top 15 candidate techniques — fast and broad, optimized for recall. The mapper also force-injects additional candidates for specific HTTP behaviors: payload download patterns query `"ingress tool transfer"` directly; upload patterns query `"web shell exploit upload"`.

**Stage 4 — Embedding Reranking**

The candidate set is reranked using the `all-MiniLM-L6-v2` sentence transformer. Both the alert query and candidate technique descriptions are embedded and compared by dot product (pre-normalized, so this equals cosine similarity). This surfaces techniques that are conceptually relevant even when exact terminology doesn't overlap with the TF-IDF vocabulary.

**Stage 5 — Hybrid Scoring & Response Actions**

Final composite scores combine three normalized signals with fixed weights:

```
final_score = (0.3 × tfidf_score) + (0.2 × embedding_score) + (0.5 × rule_score)
```

The rule scorer (`_rule_score` in `mapper.py`) adds protocol-specific signal: SMB/RDP service matches boost relevant techniques by +1.0; web shell uploads and payload downloads boost matching techniques by +2.0. Keeping rule score at 50% weight means well-understood network behaviors produce reliable classifications even when NLP scores are ambiguous.

Confidence is derived by normalizing final scores against the top match (top score = 100%). Response actions are then mapped from matched ATT&CK tactics using `response_engine.py` — for example, `lateral-movement` matches generate SMB/RDP review and east-west traffic scoping actions; `execution` matches generate process tree and PowerShell log collection actions.

---

## 🧠 Detection Workflow

| Stage | Description |
|-------|-------------|
| 🟦 Raw Logs | Zeek `conn.log` / `http.log` or Splunk JSON alerts |
| 🟨 Normalization | Source-specific adapter → consistent alert schema |
| 🔵 Triage | Keyword scoring → severity band |
| 🧠 Candidate Retrieval | TF-IDF cosine similarity → top 15 candidate techniques |
| 🧬 Semantic Reranking | `all-MiniLM-L6-v2` embedding dot product |
| ⚙️ Hybrid Scoring | 30% TF-IDF + 20% embedding + 50% rule score |
| 🎯 ATT&CK Mapping | Top 5 ranked techniques with confidence % |
| 📋 Response Actions | Tactic-mapped analyst recommendations |
| 📊 Output | `mapped_alerts.json`, `coverage_summary.json`, `attack_navigator.json` |

---

## ⚡ Quick Start (Run the Project)

### 1. Clone the repository

```bash
git clone https://github.com/shannonasmith/AI-Assisted-SOC-MITRE-ATTACK-Mapping-Engine.git
cd AI-Assisted-SOC-MITRE-ATTACK-Mapping-Engine
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Download the MITRE ATT&CK dataset

```bash
mkdir -p data/raw
curl -L "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json" \
  -o data/raw/enterprise-attack.json
```

### 5. Build the ATT&CK corpus and indexes

```bash
python -m pipeline.build_attack_corpus
python -m pipeline.build_tfidf_index
python -m pipeline.build_embeddings
```

### 6. Ingest and run

```bash
# Ingest Zeek logs
python -m pipeline.ingest_logs --source zeek --path data/zeek/

# Run full mapping pipeline
python run.py
```

**Output files written to `output/`:**
```
mapped_alerts.json        # Per-alert: triage score, ranked ATT&CK matches, per-score breakdown, response actions
coverage_summary.json     # Technique distribution across all processed alerts
attack_navigator.json     # ATT&CK Navigator-compatible layer for visual coverage analysis
```

---

## 👀 What This Looks Like in Practice

---

### 🌐 Step 1 — Multi-Source Ingestion

<div align="center">
  <img src="images/zeek-ingestion-success.png" width="700">
</div>

Zeek ASCII logs are parsed using a full `#fields`/`#types` header parser that handles tab separators, unset fields, and both `conn.log` and `http.log` formats. Each record is validated, enriched with heuristic severity and behavior hints, and normalized into the alert schema. The ingestion step confirms all records are parseable before any mapping occurs.

---

### 🔄 Step 2 — Normalization Pipeline

<div align="center">
  <img src="images/normalized-output.png" width="700">
</div>

Raw Zeek fields like `id.orig_h`, `conn_state`, and `resp_mime_types` are extracted into a consistent schema with fields for IPs, ports, protocol, service, HTTP details, severity, tags, and a `text_for_mapping` string. This is what makes NLP-based classification possible — the mapping pipeline never sees raw log lines, only the structured and enriched text field.

---

### 🔍 Step 3 — Candidate Retrieval (TF-IDF)

<div align="center">
  <img src="images/tfidf-retrieval-test.png" width="700">
</div>

The pre-built TF-IDF index (bigrams, L2-normalized, `scikit-learn`) is queried against the normalized alert text, returning the top 15 most lexically similar ATT&CK techniques from the Enterprise corpus. For HTTP alerts with specific behaviors — payload downloads or upload patterns — additional candidates are force-injected via targeted queries to ensure relevant techniques aren't missed at the retrieval stage.

---

### 🧠 Step 4 — Behavior-Based Scoring Engine

<div align="center">
  <img src="images/scoring-logic.png" width="700">
</div>

Each candidate technique receives three component scores — TF-IDF retrieval, embedding similarity, and rule-based signal — which are normalized and combined using fixed weights (0.3 / 0.2 / 0.5). The rule scorer applies protocol-specific boosts: SMB/RDP activity boosts matching lateral movement techniques; web shell upload patterns boost `T1505.003`; payload download patterns boost `T1105 - Ingress Tool Transfer`. The 50% weight on rule score ensures that well-understood network behaviors consistently surface the right techniques.

---

### ⚙️ Step 5 — ATT&CK Mapping Output

<div align="center">
  <img src="images/attack-mapping-output.png" width="700">
</div>

Each alert produces a ranked list of up to 5 ATT&CK techniques. For each match the output includes the technique ID and name, associated tactics, all four component scores (TF-IDF, embedding, rule, field match), final composite score, confidence percentage, and explanation strings from the rule scorer. Response actions are then generated by mapping matched tactics to the `response_engine.py` playbook dictionary — up to 8 deduplicated analyst actions per alert.

---

## ⚙️ Technical Pipeline

```text
Raw Logs (Zeek conn.log / http.log  or  Splunk JSON)
    ↓
Source Adapter (ZeekAdapter / SplunkAdapter)
    ↓
Normalized Alert Schema (text_for_mapping, severity, tags, protocol details)
    ↓
Triage Scoring (keyword signal → severity band)
    ↓
TF-IDF Candidate Retrieval (top 15 — recall-focused)
  + HTTP behavior force-injection (payload / upload patterns)
    ↓
Embedding Reranking (all-MiniLM-L6-v2 dot product — precision-focused)
    ↓
Hybrid Scoring (0.3 TF-IDF + 0.2 embedding + 0.5 rule score)
    ↓
Top 5 ATT&CK Techniques (confidence-normalized, with explanations)
    ↓
Tactic-Mapped Response Actions
    ↓
Output (mapped_alerts.json + coverage_summary.json + attack_navigator.json)
```

---

## 💡 What This Project Demonstrates

- End-to-end detection engineering pipeline from raw network telemetry to ranked ATT&CK output
- Production-quality Zeek log parsing with full header handling and heuristic enrichment
- Multi-source normalization supporting both network (Zeek) and endpoint (Splunk) telemetry
- NLP-based ATT&CK mapping combining TF-IDF retrieval and sentence transformer reranking
- Hybrid scoring design that keeps statistical, semantic, and rule-based signals separately weighted and explainable
- Tactic-mapped response action generation from matched ATT&CK techniques
- ATT&CK Navigator layer output for coverage visualization and gap analysis

---

## 💼 SOC Relevance

Simulates real detection engineering work:

- Alert normalization from Zeek network telemetry and Splunk SIEM exports
- ATT&CK technique classification for detection rule development and gap analysis
- Explainable per-technique scoring that an analyst can review, challenge, and act on
- Coverage reporting to identify which ATT&CK tactics and techniques are and aren't detected

---

## 🧬 Project Progression

This project is part of a **multi-phase SOC system**:

[SOC Alert Analyzer](https://github.com/shannonasmith/AI-Assisted-SOC-Alert-Analyzer) → **ATT&CK Mapping Engine (current)** → [Agentic SOC Investigation Engine](https://github.com/shannonasmith/Agentic-SOC-Investigation-Engine)

Phase 1 established alert triage with a simple keyword-to-technique dictionary lookup. This phase replaces that with a full NLP classification pipeline backed by the live ATT&CK corpus. Phase 3 takes the ranked technique output from this engine and feeds it into a stateful agentic investigation loop with IOC enrichment, SOAR playbooks, and automated decision support.

---

## 🚧 Future Work

- Integration with Phase 3 investigation engine
- Feedback loop to tune hybrid scoring weights from analyst decisions
- Threat intelligence enrichment for candidate technique boosting
- Real-time streaming ingestion pipeline
- Expanded adapter support (Suricata, Windows Event Logs)

---

## 🛠️ Tech Stack

| Component | Detail |
|-----------|--------|
| Language | Python 3 |
| TF-IDF Retrieval | `scikit-learn` (`TfidfVectorizer`, bigrams, L2-norm) |
| Embedding Reranking | `sentence-transformers` (`all-MiniLM-L6-v2`) |
| ATT&CK Data | MITRE CTI Enterprise ATT&CK JSON |
| Log Sources | Zeek `conn.log` / `http.log`, Splunk JSON |
| Index Storage | `joblib` (TF-IDF), `numpy` `.npy` (embeddings) |
| Output Formats | JSON, ATT&CK Navigator layer |

---

<div align="center">

## 👤 Shannon Smith

Cybersecurity | Detection Engineering • SOC Operations • AI-Assisted Security

</div>
