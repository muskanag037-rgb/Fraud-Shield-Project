# 🛡️ Fraud Shield – AI-Powered Transaction Fraud Detection System

**Fraud Shield** is an AI-powered financial transaction monitoring system that detects potentially fraudulent transactions using Machine Learning and behavioral analysis. It analyzes transaction patterns, calculates fraud risk scores, and triggers Multi-Factor Authentication (MFA) through OTP verification whenever suspicious activity is detected.

The main objective is to improve digital payment security by identifying unusual transaction behavior while ensuring a smooth experience for legitimate users.

---

## 🚀 Features

- 🤖 **Machine Learning-Based Detection:** Uses XGBoost and Isolation Forest for fraud analysis.
- ⚡ **Real-Time Transaction Scoring:** Evaluates transactions and generates fraud risk scores.
- 📊 **Behavioral Analysis:** Analyzes transaction amount, frequency, device usage, receiver history, and timing.
- 🔐 **OTP-Based Authentication:** Triggers additional verification for suspicious transactions.
- 📈 **Risk Assessment:** Classifies transactions based on a predefined risk threshold.
- 💾 **Transaction Management:** Stores transaction records and verification status using SQLite.
- 📉 **Performance Monitoring:** Tracks fraud detection metrics and API response latency.
- 🌐 **Interactive Dashboard:** Provides a user-friendly interface for transaction simulation and monitoring.

## 🧠 How It Works

Fraud Shield follows a multi-layered fraud detection approach:

1. **Transaction Initiation:** The user enters transaction details.
2. **Feature Engineering:** The system extracts behavioral features from transaction history.
3. **ML Prediction:** The trained machine learning model analyzes transaction patterns.
4. **Risk Scoring:** A fraud risk score is generated.
5. **Decision Making:**
   - Low-risk transaction → Approved.
   - Suspicious transaction → Additional OTP verification required.
6. **OTP Verification:** The user verifies the transaction using a six-digit OTP.
7. **Final Decision:** The transaction is approved after successful verification or declined if verification fails or expires.

## 🛠️ Tech Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Frontend | HTML, CSS, JavaScript |
| Backend | FastAPI |
| Machine Learning | XGBoost, Isolation Forest |
| Data Processing | NumPy, Pandas |
| ML Libraries | Scikit-learn, Imbalanced-learn |
| Model Serialization | Joblib |
| Database | SQLite |
| Authentication | OTP-Based MFA |
| SMS Integration | Twilio |
| Development Environment | Jupyter Notebook |

## 🤖 Machine Learning Implementation

The project uses behavioral transaction features to identify suspicious activities.

### Feature Engineering

The system considers the following features:

- Transaction Amount
- Log Transaction Amount
- Transaction Hour
- Transaction Velocity (1 Hour and 24 Hours)
- Amount Z-Score
- Amount Ratio
- New Receiver Detection
- New Device Detection
- Hour Familiarity
- Time Since Last Transaction
- Historical Transaction Count

### Models Implemented

1. **Rule-Based Baseline:** Identifies suspicious transactions using predefined conditions.
2. **Isolation Forest:** Detects unusual transaction patterns using anomaly detection.
3. **XGBoost:** Predicts the probability of fraudulent transactions.
4. **XGBoost + SMOTE:** Addresses class imbalance during model training.
5. **Final Scoring Model:** Uses trained XGBoost predictions with a configurable fraud threshold.

### Model Evaluation

The models are evaluated using:

- Precision
- Recall
- F1-Score
- PR-AUC
- False Positive Rate
- Prediction Latency

The final model achieves an F1-score of approximately **68.31%** and PR-AUC of approximately **0.8335** on the synthetic test dataset.

*Note: These results are based on synthetic transaction data and do not represent real-world banking performance.*

## 📂 Project Structure

```text
Fraud-Shield-Project/
│
├── .github/
│   └── workflows/
│       └── static.yml
│
├── backend/
│   ├── main.py
│   ├── features.py
│   ├── requirements.txt
│   │
│   └── models/
│       ├── iforest.joblib
│       ├── xgb.joblib
│       └── meta.json
│
├── frontend/
│   └── index.html
│
├── notebook/
│   └── notebook.ipynb
│
├── LICENSE
└── README.md
```

## ⚙️ Installation & Setup

Follow these steps to run Fraud Shield locally.

### 1. Clone the Repository

```bash
git clone https://github.com/muskanag037-rgb/Fraud-Shield-Project.git
```

### 2. Navigate to the Project Folder

```bash
cd Fraud-Shield-Project
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

Activate the environment:

**Windows:**
```bash
venv\Scripts\activate
```

**Linux / macOS:**
```bash
source venv/bin/activate
```

### 4. Install Dependencies

```bash
cd backend
pip install -r requirements.txt
```

### 5. Run the Backend Server

```bash
uvicorn main:app --reload
```

### 6. Open the Application

Open your browser and visit:

```text
http://127.0.0.1:8000
```

The frontend is served directly through the FastAPI backend.

**API Documentation:**

```text
http://127.0.0.1:8000/docs
```

## 🔑 API Endpoints

| HTTP Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Checks backend health and model status. |
| POST | `/score` | Analyzes a transaction and generates a risk score. |
| POST | `/verify-otp` | Verifies OTP for suspicious transactions. |
| GET | `/metrics` | Returns transaction and model performance metrics. |

### API Authentication

Protected endpoints require an API key in the request header:

```text
X-API-Key: demo-key
```

For production, configure a secure key using the `FRAUD_SHIELD_API_KEY` environment variable.

## 🔐 Security Implementation

- API key-based authentication.
- Secure OTP hash storage using HMAC.
- Time-limited OTP verification (120 seconds).
- Maximum three OTP verification attempts.
- Duplicate transaction ID protection.
- Transaction status tracking.
- Optional Twilio SMS integration.

**Note:** The application supports mock OTP mode for demonstration. Real SMS delivery requires valid Twilio credentials.

## 🔮 Future Enhancements

- Integration with real-world financial datasets.
- Deep learning-based fraud detection.
- Advanced fraud analytics and visualization.
- Integration with banking payment gateways.
- Improved real-time transaction monitoring.
- Cloud deployment and scalable infrastructure.
- Continuous model improvement using updated transaction data.

## 🎯 Project Objective

Fraud Shield demonstrates how Machine Learning, behavioral analytics, and multi-factor authentication can work together to improve digital payment security.

It aims to minimize financial fraud, identify suspicious transaction patterns, and provide an additional layer of protection for digital financial transactions.

---

## 👩‍💻 Developed By

**Muskan Agrawal**

B.Tech – Artificial Intelligence & Machine Learning

GitHub: [@muskanag037-rgb](https://github.com/muskanag037-rgb)

---

⭐ If you find this project interesting, don't forget to star the repository!

**Building smarter and safer digital transactions with AI.** 🛡️
