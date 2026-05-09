# AI Ransomware Locky Detection System

> Hệ thống AI phân tích và nhận diện ransomware Locky cùng biến thể, xác định thuật toán mã hóa cụ thể, hoạt động hoàn toàn local trên máy cá nhân.

---

## Kiến trúc hệ thống

```
┌──────────────────────────────────────┐
│         FRONTEND (Vanilla HTML/JS)    │
│  Upload file · Hiển thị kết quả phân tích  │
│  Real-time · Drag & drop · 50MB max   │
└──────────────────┬───────────────────┘
                    │ HTTP POST /api/analyze
                    ▼
┌──────────────────────────────────────┐
│          BACKEND (Flask)              │
│                                      │
│  ┌────────────┐  ┌────────────────┐  │
│  │  Feature   │→ │   ML Engine    │  │
│  │  Extractor │  │ RF+XGBoost+CNN │  │
│  │  (21 feat) │  │   Ensemble     │  │
│  └────────────┘  └───────┬────────┘  │
│                          │            │
│  ┌────────────┐  ┌───────▼────────┐  │
│  │  Locky     │← │  Classification│  │
│  │  Signature │  │  + Rule Engine │  │
│  └────────────┘  └───────────────┘  │
└──────────────────────────────────────┘
```

## Cấu trúc thư mục

```
ai_ransomware/
├── backend/
│   ├── app.py                     # Flask API server
│   └── models/
│       ├── __init__.py
│       ├── feature_extractor.py   # Trích xuất 21 đặc trưng
│       ├── locky_signatures.py   # Locky variant database
│       ├── dataset_generator.py  # Synthetic dataset generator
│       └── ml_engine.py          # ML training & inference
├── frontend/
│   └── index.html                 # Web UI (standalone)
├── requirements.txt
└── README.md
```

## Biến thể Locky được hỗ trợ

| Variant | Extension | Thuật toán | Mode | Mức độ |
|---------|-----------|-----------|------|--------|
| Locky Classic | `.locky` | RSA-2048 + AES-256 | CBC | Critical |
| Locky (Odin) | `.odin` | RSA-2048 + AES-256 | CBC | Critical |
| Locky (Thor) | `.thor` | RSA-4096 + AES-256 | CBC | Critical |
| Locky (Zepto) | `.zepto` | RSA-2048 + AES-128 | CFB | High |
| Locky (Osiris) | `.osiris` | RSA-3072 + AES-256 | GCM | Critical |
| Locky (ermaid) | `.ermaid` | RSA-4096 + AES-256 | CBC | Critical |

## Đặc trưng trích xuất (21 features)

| Nhóm | Features |
|------|---------|
| Entropy | Shannon entropy, block entropy (mean/std/high_ratio/max) |
| Byte frequency | Chi-square, byte uniformity, most common ratio, skewness, kurtosis |
| N-gram | Bigram entropy, trigram entropy, n-gram repetition |
| Cấu trúc file | PE/ZIP/JPEG/PNG/PDF detection, printable ratio, null run |
| Cipher detection | Cipher block size, cipher pattern score, entropy pyramid |
| Locky-specific | Locky string score, encrypted marker score, extension match |

## API Endpoints

```
GET  /api/health       - Health check
GET  /api/variants    - Danh sách 6 biến thể Locky
POST /api/analyze     - Upload file để phân tích
POST /api/train       - Trigger ML training (background)
GET  /api/stats       - Thông tin models đã train
```

## Cài đặt và chạy

### 1. Tạo môi trường Python

```bash
# Tạo virtual environment (khuyến nghị)
python -m venv venv

# Activate
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# Cài dependencies
pip install -r requirements.txt
```

### 2. Khởi động Backend

```bash
cd backend
python app.py
```

Server chạy tại `http://localhost:5000`

### 3. Mở giao diện Web

Có 2 cách:

**Cách A - Trực tiếp:** Mở file `frontend/index.html` trong trình duyệt.

**Cách B - Qua server Flask (khuyến nghị):**

```bash
# Backend đã serve frontend tĩnh
# Truy cập: http://localhost:5000
```

### 4. Train Models (lần đầu chạy)

Model được load tự động. Để retrain:

```bash
# Qua API
curl -X POST http://localhost:5000/api/train \
  -H "Content-Type: application/json" \
  -d '{"n_clean": 500, "n_per_variant": 100, "force_retrain": true}'
```

Hoặc train trực tiếp bằng Python:

```python
from backend.models import MLEngine
engine = MLEngine()
results = engine.train(n_clean=500, n_per_variant=100)
```

## Output phân tích

Mỗi lần phân tích trả về:

```json
{
  "file": {
    "name": "report.pdf.odin",
    "size_bytes": 2048576,
    "sha256": "a1b2c3...",
    "md5": "d4e5f6..."
  },
  "analysis": {
    "is_locky": true,
    "variant": "locky-odin",
    "confidence": 0.94,
    "encryption_algorithm": "RSA-2048 + AES-256-CBC",
    "severity": "critical",
    "recommended_action": "ISOLATE immediately..."
  },
  "indicators": [
    "shannon_entropy=7.84 (>7.2: encrypted-like)",
    "high_entropy_ratio=98% (>70% blocks high entropy)",
    "cipher_pattern=0.82 (cipher block pattern detected)"
  ],
  "feature_scores": {
    "shannon_entropy": 7.84,
    "cipher_pattern_score": 0.82,
    "entropy_pyramid_score": 0.96
  }
}
```

## ML Models

| Model | Mục đích | Ưu điểm |
|-------|---------|---------|
| Random Forest | Phân loại nhanh | Robust, interpretable |
| XGBoost | Xác định variant | High accuracy on imbalanced data |
| CNN 1D | Phân tích byte sequence | Phát hiện pattern phức tạp |
| Ensemble | Kết quả cuối cùng | Kết hợp cả 3 |

## Giới hạn

- File tối đa **50MB**
- Dataset hiện tại là **synthetic** — khuyến nghị thu thập mẫu thực để tăng độ chính xác
- Hệ thống **không** giải mã được file — chỉ phân tích và nhận diện
- Không có kết nối internet — hoạt động 100% local

## Cải thiện độ chính xác

1. Thu thập dataset thực từ sandbox environment
2. Thêm more Locky variants (Bad Rabbit, NotPetya...)
3. Train với PyTorch CNN thay vì Keras
4. Thêm YARA rules integration
5. Deploy lên GPU để tăng tốc inference
