SQL Injection Detection Module using Machine Learning
Attacker (Kali) → Apache :80 → Flask ML Proxy :5000 → DVWA :8080
## Mô hình lab

|      Máy     |         Vai trò        |      IP        |
|--------------|------------------------|----------------|
| Kali Linux   |         Attacker       | 192.168.22.150 |
| Ubuntu 24.04 | Web Server + ML Module | 192.168.22.160 |

## Kết quả mô hình

| Metric | Random Forest |
|---|---|
| Accuracy | 99.61% |
| ROC-AUC | 99.94% |
| False Positive | 3/3908 |

## Cài đặt

```bash
git clone https://github.com/YOUR_USERNAME/sqli-detection-ml
cd sqli-detection-ml
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python3 src/proxy_server.py
```

## Cấu trúc project
sqli-detection/
├── data/                  # Dataset
├── model/                 # Trained model (.pkl)
├── src/
│   ├── feature_extractor.py
│   ├── train_model.py
│   ├── proxy_server.py
│   └── evaluate.py
└── requirements.txt
