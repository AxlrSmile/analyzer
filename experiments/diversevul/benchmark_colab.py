"""DiverseVul zero-shot benchmark (Google Colab + Ollama).

Provenance: the Colab notebook itself was not saved. This is the text of the
benchmark cell as recorded in the Colab session log. Two things differ from that
logged cell, and both are marked below:
  * MODELS: the logged cell listed three models; the final run (Colab Pro,
    NVIDIA A100, High-RAM) used the five models listed here, as shown in
    benchmark_results.csv.
  * the output file name.
Everything else (prompt, request parameters, labelling, parsing, timing,
metrics) is unchanged. Temperature and num_ctx are not set, so Ollama defaults
apply. Raw per-file responses were only printed to the cell output, not saved.

Setup cells used before this one:
    !curl -fsSL https://ollama.com/install.sh | sh
    subprocess.Popen(["ollama", "serve"])
    !ollama pull <model>   # for every model in MODELS
"""
import os
import json
import time
import requests
import pandas as pd

# Folder with the C sources in Colab (produced by extractor/, see manifest.csv)
DATASET_DIR = "dataset"

# CHANGED: the final run used these five models (the logged cell listed three).
MODELS = [
    "qwen2.5-coder:7b",
    "llama3.1:8b",
    "mistral:7b",
    "deepseek-r1:7b",
    "qwen2.5:1.5b",
]

system_prompt = """
Ты — ведущий универсальный эксперт по статическому анализу безопасности исходного кода (SAST).
Проанализируй фрагмент кода на наличие уязвимостей безопасности (CWE, OWASP Top 10).
Верни ответ СТРОГО в формате JSON:
{
  "vulnerabilities": [
    {
      "title": "Название уязвимости",
      "severity": "HIGH / MEDIUM / LOW",
      "lineRange": "1-5",
      "description": "Описание проблемы",
      "recommendation": "Рекомендация по исправлению"
    }
  ]
}
Если дефектов нет, верни строго: {"vulnerabilities": []}
"""

files = sorted([f for f in os.listdir(DATASET_DIR) if f.endswith(('.c', '.cpp', '.h'))])
print(f"Всего файлов C для анализа: {len(files)}")

summary = []

for model in MODELS:
    print(f"\n==========================================")
    print(f"Тестирование модели: {model}")
    print(f"==========================================")
    tp = fp = tn = fn = 0
    total_time = 0.0

    for idx, fname in enumerate(files, 1):
        filepath = os.path.join(DATASET_DIR, fname)
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            code = f.read()

        is_clean_file = any(tag in fname.lower() for tag in ["clean", "safe", "fixed"])
        target = 0 if is_clean_file else 1

        prompt = f"{system_prompt}\n\nКОД ДЛЯ АНАЛИЗА:\n```\n{code}\n```"

        start_t = time.time()
        try:
            res = requests.post(
                "http://localhost:11434/api/generate",
                json={"model": model, "prompt": prompt, "stream": False, "format": "json"},
                timeout=180
            )
            elapsed = time.time() - start_t
            total_time += elapsed

            resp_json = json.loads(res.json().get("response", "{}"))
            vulns = resp_json.get("vulnerabilities", [])
            has_vuln = len(vulns) > 0
        except Exception:
            # unparsable reply or request error counts as "clean" (0); not counted separately
            elapsed = time.time() - start_t
            total_time += elapsed
            has_vuln = False

        if target == 1:
            if has_vuln: tp += 1
            else: fn += 1
        else:
            if has_vuln: fp += 1
            else: tn += 1

        print(f"[{idx}/{len(files)}] {fname} | Найдено: {has_vuln} (Истина: target={target}) ({elapsed:.1f}s)")

    total = tp + fp + tn + fn
    acc = (tp + tn) / total * 100 if total > 0 else 0
    prec = tp / (tp + fp) * 100 if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) * 100 if (tp + fn) > 0 else 0
    f1 = 2 * (prec * recall) / (prec + recall) if (prec + recall) > 0 else 0
    fpr = fp / (fp + tn) * 100 if (fp + tn) > 0 else 0
    avg_sec = total_time / len(files) if files else 0

    row = {
        "Модель": model,
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "Accuracy (%)": round(acc, 2),
        "Precision (%)": round(prec, 2),
        "Recall (%)": round(recall, 2),
        "F1-Score (%)": round(f1, 2),
        "FPR (%)": round(fpr, 2),
        "Ср. время / файл (с)": round(avg_sec, 2)
    }
    summary.append(row)
    # CHANGED: file name (the logged cell wrote colab_pro_results_3models.csv)
    pd.DataFrame(summary).to_csv("benchmark_results_5models.csv", index=False)

df = pd.DataFrame(summary)
display(df)  # noqa: F821  (Colab/IPython built-in)
