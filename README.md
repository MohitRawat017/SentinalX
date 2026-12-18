# SentinelX

**An adaptive security layer for Web3 apps on Algorand.** SentinelX adds wallet sign-in with Pera Wallet, rule-based login and transaction risk scoring, GuardLayer data-loss prevention, and a Merkle audit trail anchored on Algorand TestNet.

> The GitHub repository is named `SentinalX`; the product name used in the app and documentation is **SentinelX**.
>
> Live demo: [sentinal-x-puce.vercel.app](https://sentinal-x-puce.vercel.app)

---

## Contents

- [Features](#features)
- [How risk scoring works](#how-risk-scoring-works)
- [Architecture](#architecture)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Getting started](#getting-started)
- [Environment configuration](#environment-configuration)
- [Usage](#usage)
- [API overview](#api-overview)
- [Testing](#testing)
- [Limitations](#limitations)
- [Historical documents](#historical-documents)
- [License](#license)

---

## Features

- **Pera Wallet sign-in** — connect with Pera Wallet, sign a nonce message, and receive a JWT session. The backend verifies the signature against the Algorand address and records login events. A built-in **demo flow** (`Try the Demo Flow`) works without a wallet.
- **Rule-based login risk engine** — scores each login from four graduated factors: new device, new country, rapid attempts, and unusual login hour. Returns a score, a risk band, and an explanation.
- **Transaction risk engine** — scores transfers with four weighted rules: amount deviation, frequency anomaly, first-time recipient, and urgency language in recent chat context.
- **Security enforcement and trust score** — combines login, guard, and transaction events into a 0–100 trust score with `active`, `step_up_required`, `restricted`, and `locked` states. Step-up re-signs a challenge; lockouts use a short demo cooldown.
- **GuardLayer data-loss prevention** — scans text with regex categories (credentials, payment data, personal data, and more), adds a risk score (`80` per high-critical match, `50` per sensitive match, `25` per contextual match), and blocks at `>= 70` or warns at `>= 40`. If `OPENROUTER_API_KEY` is set, a second LLM layer (`meta-llama/llama-3.2-3b-instruct:free`) checks for leaks that regex misses; without a key, GuardLayer runs regex-only. User overrides are recorded for audit.
- **Merkle audit trail on Algorand** — batches event hashes into a Merkle tree, stores inclusion proofs locally, and anchors the Merkle root on an Algorand TestNet application (`store_batch` writes `last_root` and increments `batch_count`). Chain anchoring activates only when `ALGO_APP_ID` and `ALGO_MNEMONIC` are configured. Explorer links use the Pera Wallet TestNet explorer.
- **Security dashboard** — risk timeline, login-origin map, recent events, trust score, and a deterministic security report generated from stored data (no LLM call).
- **Attack simulation lab** — scenarios: `suspicious_login`, `normal_login`, `data_leak`, `clean_text`, `burst_attack`, `risky_transaction`, `safe_transaction`, and `full_demo` (the dashboard's "Seed Demo Data" button runs `full_demo`).
- **JavaScript SDK** — GuardLayer helpers (`sdk/src/guardlayer.js`). Note: `sdk/src/auth.js` still targets legacy Ethereum SIWE (`window.ethereum`) and has not yet been updated to Algorand wallet signing.

---

## How risk scoring works

The risk engines are **weighted rule-based systems**, not machine-learning models. The backend requirements contain no ML dependencies (`scikit-learn`, `numpy`, and `shap` are not used). Older design notes in this repository mention IsolationForest, SHAP, Solidity, and Ethereum Sepolia; those describe an earlier design and are not part of the current implementation.

### Login risk score (`backend/app/services/risk_engine.py`)

```text
raw_score = new_device × 0.4 + new_country × 0.4 + rapid_attempts × 0.6 + abnormal_time × 0.2
risk_score = min(raw_score / 1.6, 1.0)
```

| Factor | Weight | Graduated values |
|---|---|---|
| New device | 0.4 | `0.0` known user-agent hash; `0.4` new device when the wallet already has 5+ known devices; `0.6` with 3–4 known devices; `1.0` otherwise, or when there is no user agent/history |
| New country | 0.4 | `0.0` known country or no geodata; `0.5` first login or when 5+ countries are already known; `1.0` new country |
| Rapid attempts | 0.6 | Logins in the last 10 minutes: `0` for fewer than 2, `0.3` for 2, `0.6` for 3, `0.8` for 4, `1.0` for 5+ |
| Abnormal time | 0.2 | Login hour outside 06:00–22:00 UTC |

Risk bands: `low` below `0.4`, `medium` below `0.7`, `high` at `0.7` or above. Auth marks step-up as required when the score reaches `settings.RISK_MEDIUM` (`0.7`).

Note: the constants use three decimal weights (`0.4`, `0.6`, etc.), so the real maximum raw score is `1.6`. Weights and thresholds are code constants, not learned parameters.

### Transaction risk score (`backend/app/services/transaction_risk.py`)

| Factor | Weight |
|---|---|
| Amount deviation | 0.35 |
| Frequency anomaly | 0.25 |
| First-time recipient | 0.20 |
| Urgency language | 0.20 |

The weighted sum is normalized by `1.0`; thresholds are `0.3` (safe) and `0.6` (step-up), with a one-minute cooldown for high-risk transfers.

---

## Architecture

```mermaid
flowchart LR
    subgraph Client["Browser (React 18 + Vite + Tailwind)"]
        UI["Login / Dashboard / GuardLayer / Audit / Simulation / Chat"]
        PERA["Pera Wallet"]
        ETH["window.ethereum (chat transfer demo)"]
    end

    subgraph API["FastAPI backend (Python 3.11)"]
        ROUTERS["Routers: /auth /risk /guard /audit /simulation /dashboard /chat /transactions"]
        RISK["RiskEngine (weighted rules)"]
        TXRISK["TransactionRiskEngine (weighted rules)"]
        ENF["SecurityEnforcement (trust score)"]
        GUARD["GuardLayer (regex + optional LLM)"]
        MERKLE["MerkleBatcher (batch 50 / 300 s)"]
    end

    PG[("PostgreSQL (asyncpg)")]
    OR["OpenRouter API (optional)"]
    ALGO["Algorand TestNet + PyTeal audit app"]

    UI --> ROUTERS
    PERA --> UI
    ETH --> UI
    ROUTERS --> RISK
    ROUTERS --> TXRISK
    ROUTERS --> ENF
    ROUTERS --> GUARD
    ROUTERS --> MERKLE
    RISK --> PG
    TXRISK --> PG
    ENF --> PG
    GUARD --> PG
    GUARD -. optional .-> OR
    MERKLE --> PG
    MERKLE --> ALGO
```

Key points:

- Authentication and audit anchoring use **Algorand** (Pera Wallet, Ed25519 signatures, `py-algorand-sdk`, PyTeal).
- The chat transfer demo still uses **Ethereum-style** request fields (`amount_eth`) and MetaMask (`window.ethereum`) for sending; it is separate from the Algorand audit trail.
- GuardLayer's LLM layer is optional; the regex layer always runs.

---

## Tech stack

| Layer | Technologies |
|---|---|
| Backend | Python 3.11, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2 (async), asyncpg, python-jose, PyNaCl, py-algorand-sdk, OpenAI Python client (for OpenRouter) |
| Frontend | React 18, Vite 5, Tailwind CSS 3, React Router, Zustand, Axios, Recharts, React-Leaflet, `@perawallet/connect`, react-markdown |
| Smart contract | PyTeal (TEAL v6), Algorand TestNet, `algosdk` |
| SDK | Vanilla JavaScript bundled with esbuild |
| Database | PostgreSQL |

---

## Project structure

```text
SentinalX/
├── backend/
│   ├── app/
│   │   ├── config.py            # Pydantic settings from environment
│   │   ├── database.py          # Async SQLAlchemy engine/session + table init
│   │   ├── models/models.py     # ORM models
│   │   ├── routers/             # auth, risk, guard, audit, simulation, dashboard, chat, transactions
│   │   └── services/            # risk_engine, transaction_risk, enforcement, guard_layer, merkle, blockchain
│   ├── main.py                  # FastAPI app, lifespan, background Merkle batcher
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── pages/               # LoginPage, Dashboard, GuardLayerPage, AuditPage, SimulationPage, ChatPage
│   │   ├── components/          # Navbar, charts, maps, modals, landing sections
│   │   ├── api.js               # REST client
│   │   └── api/blockchain.js    # Algorand explorer/address helpers
│   ├── .env.development         # VITE_API_URL=http://localhost:8000
│   └── package.json
├── contracts/
│   ├── audit_contract.py        # PyTeal approval/clear programs
│   ├── deploy.py                # Compile and deploy to Algorand (testnet/localnet)
│   ├── approval.teal, clear.teal
│   └── requirements.txt
├── sdk/                         # JavaScript SDK (auth + GuardLayer)
├── walkthrough.md, project_discription.md, update.md   # historical design notes
└── README.md
```

---

## Getting started

### Prerequisites

| Requirement | Notes |
|---|---|
| Python | 3.11 recommended (`backend/runtime.txt` pins `python-3.11.8`); the code uses 3.10+ syntax |
| Node.js | 18+ (Vite 5) |
| PostgreSQL | A running server and an empty database named `sentinelx` (or your own `DATABASE_URL`) |
| Pera Wallet | Optional; needed for real wallet login. The demo flow works without it |
| Algorand account | Optional; a funded TestNet account is needed only for on-chain anchoring |
| MetaMask | Optional; needed only for the chat "send ETH" demo |

### 1. Clone

```bash
git clone https://github.com/MohitRawat017/SentinalX.git
cd SentinalX
```

### 2. Create the database

```bash
# Example with a local PostgreSQL install
createdb sentinelx
```

Set `DATABASE_URL` in `backend/.env` if your user, password, host, or database name differs from the default `postgresql+asyncpg://localhost:5432/sentinelx`. Tables are created on startup.

### 3. Backend

**Windows (PowerShell):**

```powershell
cd backend
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Edit .env (set DATABASE_URL and SECRET_KEY; API keys are optional)
uvicorn main:app --reload --port 8000
```

**Linux / macOS:**

```bash
cd backend
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env (set DATABASE_URL and SECRET_KEY; API keys are optional)
uvicorn main:app --reload --port 8000
```

Verify the backend:

```bash
curl http://localhost:8000/health
# {"status":"healthy"}
```

API docs: <http://localhost:8000/docs>.

### 4. Frontend

Open a second terminal at the repository root:

```bash
cd frontend
npm install
npm run dev
```

The Vite dev server uses port **5173** (`frontend/vite.config.js`) and proxies `/api` to `http://localhost:8000`. `frontend/.env.development` sets `VITE_API_URL=http://localhost:8000`.

For a production build, set `VITE_API_URL` to your deployed backend URL, then run `npm run build`.

### 5. Smart contract (optional, Algorand TestNet)

The audit contract is written in PyTeal. Use the backend virtual environment or create a new one, then:

```bash
cd contracts
pip install -r requirements.txt

# Regenerate approval.teal and clear.teal
python audit_contract.py

# Set ALGO_MNEMONIC (25-word TestNet account mnemonic) in backend/.env first.
# Deploy and write ALGO_APP_ID / AUDIT_APP_ID back to backend/.env:
python deploy.py --environment testnet --env-file ../backend/.env
```

`deploy.py` reads `ALGO_ALGOD_URL`/`ALGO_ALGOD_TOKEN` (defaults: AlgoNode TestNet), creates the application with one global uint and one global byte-slice, and writes the new app ID to `backend/.env`. Use `--no-write-env` to skip that write. Never commit a mnemonic or private key.

### 6. JavaScript SDK (optional)

```bash
cd sdk
npm install
npm run build
```

---

## Environment configuration

Backend variables are defined in `backend/app/config.py` and listed in `backend/.env.example`:

| Variable | Required | Purpose |
|---|---|---|
| `SECRET_KEY` | Recommended | JWT signing key. A development default exists in code; change it for any deployment |
| `DATABASE_URL` | Yes for local use | Async PostgreSQL URL (default `postgresql+asyncpg://localhost:5432/sentinelx`) |
| `DATABASE_SSL_MODE` | No | Optional SSL mode for managed databases |
| `RESET_DB_ON_STARTUP` | No | Set `true` to drop and recreate tables on startup |
| `FRONTEND_URL` | No | CORS origin (default `http://localhost:5173`) |
| `OPENROUTER_API_KEY` | No | Enables GuardLayer's LLM scan layer |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | No | JWT lifetime (default `60`) |
| `ALGO_ALGOD_URL`, `ALGO_ALGOD_TOKEN` | No | Algorand node (default AlgoNode TestNet, empty token) |
| `ALGO_APP_ID` | No | Deployed audit app ID; anchoring is off while `0` |
| `ALGO_MNEMONIC` | No | 25-word TestNet account mnemonic used to submit anchor transactions |
| `ALGO_NETWORK` | No | `testnet` (default) or `localnet` |
| `ALGO_EXPLORER_TX_BASE` | No | Explorer base URL (default Pera TestNet explorer) |

Frontend variables:

| Variable | Purpose |
|---|---|
| `VITE_API_URL` | Backend base URL. `frontend/.env.development` points to `http://localhost:8000`. Production builds need a non-loopback URL |

Legacy `SEPOLIA_RPC_URL`, `DEPLOYER_PRIVATE_KEY`, and `AUDIT_CONTRACT_ADDRESS` settings still exist in `config.py` but are not used by the current Algorand implementation. Do not set them.

---

## Usage

1. Start PostgreSQL, the backend, and the frontend.
2. Open <http://localhost:5173>.
3. Click **Try the Demo Flow** to log in with the built-in demo wallet, or **Continue with Pera Wallet** to sign in with a real Algorand wallet.
4. On the dashboard, click the demo data button to run the `full_demo` simulation (runs the attack scenarios and populates the dashboard).
5. Explore the risk timeline, login map, recent events, GuardLayer scanner, audit batches, and simulation lab.
6. To verify an audit batch, open the Audit page and use the proof/verify flow; explorer links point to the Algorand TestNet explorer when an anchored transaction exists.

Useful checks:

```bash
curl http://localhost:8000/health
curl http://localhost:8000/simulation/scenarios
```

Real API-key-backed LLM scanning, on-chain anchoring, and wallet login need the external services configured above. The demo login and rule-based scoring work without them (a database is still required).

---

## API overview

All routes are prefixed by group; see `/docs` for request and response schemas.

| Group | Main endpoints |
|---|---|
| Auth (`/auth`) | `GET /nonce`, `POST /verify`, `GET /session`, `POST /logout`, `POST /challenge`, `POST /step-up-verify`, `GET /security-state`, `POST /security-state/refresh` |
| Risk (`/risk`) | `POST /score`, `GET /timeline`, `GET /map`, `GET /stats` |
| GuardLayer (`/guard`) | `POST /scan`, `POST /override`, `GET /events`, `GET /stats` |
| Audit (`/audit`) | `GET /stats`, `GET /batches`, `POST /batch`, `GET /proof/{merkle_root}/{event_hash}`, `POST /verify`, `GET /pending` |
| Simulation (`/simulation`) | `GET /scenarios`, `POST /run` |
| Dashboard (`/dashboard`) | `GET /overview`, `GET /security-report`, `GET /trust-score` |
| Chat (`/chat`) | `GET /conversations`, `GET /conversations/{conversation_id}/messages`; WebSocket chat |
| Transactions (`/transactions`) | `POST /evaluate`, `POST /confirm`, `GET /history`, `GET /stats` |

---

## Testing

Run the deterministic offline unit tests for `RiskEngine`, `TransactionRiskEngine`, and FastAPI startup/health/risk routes (no PostgreSQL required for unit tests):

```bash
cd backend
python -m unittest discover -s tests -v
```

Build the frontend bundle:

```bash
cd frontend
npm ci
npm run build
```

To verify a running backend server with PostgreSQL:

```bash
curl http://localhost:8000/health
# expected: {"status":"healthy"}
```

---

## Limitations

- **Rule-based, not ML:** risk scores come from fixed weights and thresholds; there is no IsolationForest, SHAP, or trained model in the code.
- **Legacy Ethereum runtime paths (proposed for separate cleanup PRs):**
  - `sdk/src/auth.js` and `sdk/package.json` still use `window.ethereum` SIWE (`Chain ID: 11155111`), which `/auth/verify` now rejects because the backend requires Algorand addresses.
  - `frontend/src/pages/ChatPage.jsx` (`handleSendEth`) still calls MetaMask (`eth_sendTransaction`) and sends the resulting hash to `/transactions/confirm`, which verifies Algorand transactions.
  - `frontend/src/pages/Dashboard.jsx`, `frontend/src/pages/SimulationPage.jsx`, and `backend/app/routers/simulation.py` still use `0x...` sample/fallback addresses.
  - `backend/app/routers/transactions.py` and `backend/app/services/transaction_risk.py` still name the amount field `amount_eth` and emit `"Safe — proceed to MetaMask"` despite validating Algorand addresses and verifying ALGO payments; `backend/app/routers/auth.py` still names its request schema `SIWEVerifyRequest`.
  - `backend/app/config.py` still retains unused `SEPOLIA_RPC_URL`, `DEPLOYER_PRIVATE_KEY`, and `AUDIT_CONTRACT_ADDRESS` settings, and `backend/app/services/blockchain.py` retains `LEGACY_TRANSACTION_NETWORK = "ethereum_sepolia"` for legacy DB row compatibility.
- **In-memory state:** nonces and step-up challenges are stored in an in-memory dictionary/table with short expiry; restarting the backend clears challenges. Rate/trust state depends on the database.
- **Optional features fail soft:** GuardLayer skips the LLM layer without `OPENROUTER_API_KEY`; Merkle batches are stored in the database without a transaction hash when Algorand anchoring is not configured.
- **TestNet only by default:** explorer URLs and the default node point to TestNet; there are no production network presets.
- **No migrations:** tables are created with SQLAlchemy metadata on startup.
- **Historical documents:** `walkthrough.md` and `project_discription.md` are early design notes. They still mention IsolationForest, SHAP, Solidity, and Ethereum Sepolia and should not be read as a description of the current code.

---

## Historical documents

`walkthrough.md`, `project_discription.md`, and `update.md` are kept as a record of earlier design work. `update.md` is a frontend refactor brief. The first two describe a planned ML/Ethereum design that was replaced by the weighted-rule/Algorand implementation.

---

## License

MIT — see [LICENSE](LICENSE). This also matches the `"license": "MIT"` declaration in `sdk/package.json`.
