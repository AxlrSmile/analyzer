# DiverseVul Dataset Extractor & SAST Benchmark Generator

Автономная консольная утилита на Java (Maven) для потоковой нарезки, фильтрации и подготовки сбалансированного датасета исходного кода C/C++ из большого файла DiverseVul (JSONL).

---

## 📌 Основные возможности

1. **Потоковая обработка без перегрузки памяти (Streaming / `BufferedReader`)**:
   - Читает файл построчно с использованием `Jackson ObjectMapper`, не загружая 700+ МБ JSONL в оперативную память.
   - Потребление памяти < 64 МБ, скорость обработки ~9 000+ строк/сек.

2. **Строгий баланс классов**:
   - Ровно **1 000 файлов** C/C++ исходного кода:
     - **500 уязвимых** (`target == 1`)
     - **500 безопасных / чистых** (`target == 0`)

3. **Фильтрация по длине функций**:
   - Отбираются функции размером от **10 до 150 строк** (отсеиваются однострочники, тривиальные заглушки и нечитаемые монструозные файлы).

4. **Стандартизированное именование файлов для SAST-бенчмарков**:
   - Уязвимые функции: `vuln_<cwe_id>_<index>.c` (например, `vuln_cwe787_01.c`)
   - Безопасные функции: `clean_<cwe_id>_<index>.c` (например, `clean_cwe787_01.c`)
   - Индексы форматируются с ведущим нулём (`01`, `02`...) и автоматически инкрементируются без риска перезаписи.

5. **Генерация каталога и метаданных**:
   - В директории с результатами создаётся `manifest.csv`, связывающий каждый файл с его проектом, commit hash, CWE, длиной и категорией.

6. **Информативный консольный лог**:
   - Индикатор прогресса в реальном времени (скорость, число сохранённых и отфильтрованных строк).
   - Итоговая сводная таблица распределения по всем категориям CWE.

---

## 📁 Структура проекта

```
.
├── pom.xml                               # Конфигурация сборки Maven (Java 17+, Jackson, Shade Plugin)
├── README.md                             # Документация по использованию
├── diversevul_20230702.json              # Исходный файл датасета DiverseVul
├── benchmark_100_dataset/                # Сгенерированный бенчмарк (1000 .c файлов + manifest.csv)
│   ├── vuln_cwe787_01.c
│   ├── clean_cwe787_01.c
│   ├── manifest.csv
│   └── ...
└── src
    ├── main/java/com/benchmark/diversevul
    │   ├── DatasetExtractorApp.java      # Главный класс с CLI интерфейсом и отчётом
    │   ├── config/ExtractorConfig.java   # Парсер аргументов командной строки и настройки
    │   ├── model/DiverseVulRecord.java   # Модель записи C/C++ функции
    │   ├── model/CweStats.java           # Статистика распределения по CWE
    │   └── service/DatasetProcessor.java # Потоковый процессор, фильтры и запись файлов
    └── test/java/com/benchmark/diversevul
        └── DatasetExtractorAppTest.java  # Юнит-тесты на фильтрацию, именование и подсчёт строк
```

---

## 🚀 Сборка проекта

Требуется:
- **Java**: 17 или 21
- **Maven**: 3.6+

Сборка автономного исполняемого JAR (fat JAR со всеми зависимостями):
```bash
mvn clean package
```

После успешной сборки исполняемый файл будет доступен по пути:
`target/diversevul-dataset-extractor-1.0.0.jar`

Запуск юнит-тестов:
```bash
mvn test
```

---

## 💻 Запуск утилиты

### Быстрый запуск по умолчанию
Если файл `diversevul_20230702.json` находится в текущей директории, просто выполните:
```bash
java -jar target/diversevul-dataset-extractor-1.0.0.jar
```
*Утилита автоматически извлечёт 500 уязвимых и 500 безопасных файлов в папку `./benchmark_100_dataset`.*

Или через Maven:
```bash
mvn exec:java
```

---

### Параметры командной строки

```bash
java -jar target/diversevul-dataset-extractor-1.0.0.jar [опции]
```

Или с позиционными аргументами:
```bash
java -jar target/diversevul-dataset-extractor-1.0.0.jar <путь_к_jsonl> <выходная_папка>
```

#### Доступные флаги:
| Флаг | Описание | По умолчанию |
|------|----------|--------------|
| `-i`, `--input <файл>` | Путь к исходному JSONL файлу DiverseVul | `diversevul_20230702.json` |
| `-o`, `--output <папка>` | Директория для сохранения `.c` файлов | `./benchmark_100_dataset` |
| `-v`, `--vuln-count <N>` | Количество уязвимых функций (`target=1`) | `500` |
| `-c`, `--clean-count <N>` | Количество безопасных функций (`target=0`) | `500` |
| `--min-lines <N>` | Минимальное число строк в функции | `10` |
| `--max-lines <N>` | Максимальное число строк в функции | `150` |
| `--max-per-cwe <N>` | Ограничение на макс. кол-во файлов на один CWE (0 = без ограничений) | `0` |
| `--require-cwe <bool>` | Требовать наличие валидного CWE в записи | `true` |
| `--allow-empty-cwe` | Разрешить записи без CWE (присваивается `fallback-cwe`) | `false` |
| `-h`, `--help` | Показать справку | — |

---

### Примеры запуска

1. **Извлечь в другую директорию с нестандартным числом файлов (например, 100/100):**
   ```bash
   java -jar target/diversevul-dataset-extractor-1.0.0.jar -i diversevul_20230702.json -o ./my_sast_benchmark -v 100 -c 100
   ```

2. **Задать фильтр строк (от 20 до 80 строк):**
   ```bash
   java -jar target/diversevul-dataset-extractor-1.0.0.jar --min-lines 20 --max-lines 80
   ```

3. **Ограничить доминирование отдельных CWE (максимум по 30 функций на каждый CWE):**
   ```bash
   java -jar target/diversevul-dataset-extractor-1.0.0.jar --max-per-cwe 30
   ```

---

## 📊 Пример вывода утилиты

```text
================================================================================
           DiverseVul Dataset Extractor & SAST Benchmark Generator              
================================================================================
  Input File:         C:\Users\Admin\Desktop\diversevul\diversevul_20230702.json
  Output Directory:   C:\Users\Admin\Desktop\diversevul\benchmark_100_dataset
  Target Balanced:    500 Vulnerable (target=1) + 500 Clean (target=0) = 1000 Total
  Function Filter:    10 to 150 lines
  Naming Convention:  vuln_<cwe_id>_<index>.c / clean_<cwe_id>_<index>.c
================================================================================

[INFO] Processing dataset stream line-by-line...
[PROGRESS] Read: 20,131 lines | Vuln: 500/500 (OK) | Clean: 500/500 (OK) | Filtered: 1,061 | Speed: 9,096 lines/s

================================================================================
                           EXTRACTION COMPLETED                                 
================================================================================
  Total lines read from file:       20,131
  Vulnerable files saved (target=1): 500 / 500
  Clean files saved (target=0):      500 / 500
  Total C/C++ files generated:      1,000 / 1,000
--------------------------------------------------------------------------------
  Filter & Skip Statistics:
    - Skipped (too short < 10 lines): 385
    - Skipped (too long > 150 lines):  146
    - Skipped (missing/empty CWE):     530
    - Skipped (category quota reached):18,069
--------------------------------------------------------------------------------
  BREAKDOWN BY CWE CATEGORY (Saved Files):
--------------------------------------------------------------------------------
  CWE Category     | Vulnerable   | Clean        | Total       
  -----------------+--------------+--------------+-------------
  cwe119           | 74           | 81           | 155         
  cwe120           | 9            | 0            | 9           
  cwe125           | 1            | 0            | 1           
  cwe134           | 1            | 0            | 1           
  cwe16            | 2            | 20           | 22          
  cwe189           | 94           | 70           | 164         
  cwe190           | 7            | 0            | 7           
  cwe193           | 1            | 0            | 1           
  cwe20            | 67           | 71           | 138         
  cwe200           | 60           | 56           | 116         
  cwe22            | 3            | 0            | 3           
  cwe264           | 28           | 21           | 49          
  cwe269           | 1            | 0            | 1           
  cwe287           | 9            | 0            | 9           
  cwe310           | 16           | 0            | 16          
  cwe346           | 5            | 0            | 5           
  cwe362           | 19           | 5            | 24          
  cwe399           | 51           | 73           | 124         
  cwe400           | 15           | 0            | 15          
  cwe415           | 5            | 0            | 5           
  cwe476           | 4            | 0            | 4           
  cwe59            | 1            | 0            | 1           
  cwe617           | 6            | 0            | 6           
  cwe772           | 3            | 0            | 3           
  cwe787           | 12           | 77           | 89          
  cwe909           | 3            | 0            | 3           
  cwe94            | 3            | 26           | 29          
  -----------------+--------------+--------------+-------------
  TOTAL (27 CWEs)  | 500          | 500          | 1000        
--------------------------------------------------------------------------------
  Execution Time:    2.22 seconds (9,055 lines/sec)
  Output Directory:  C:\Users\Admin\Desktop\diversevul\benchmark_100_dataset
  Manifest Index:    C:\Users\Admin\Desktop\diversevul\benchmark_100_dataset\manifest.csv
================================================================================
```

---

## 📑 Формат манифеста (`manifest.csv`)

```csv
filename,target,category,cwe,lines,project,commit_id
vuln_cwe264_01.c,1,vulnerable,cwe264,22,php-src,055ecbc62878e86287d742c7246c21606cee8183
vuln_cwe787_01.c,1,vulnerable,cwe787,66,qemu,b2eb849d4b1fdb6f35d5c46958c7f703cf64cfef
clean_cwe119_01.c,0,clean,cwe119,30,linux,4b14d2a1387d995c52bbdf15f69ce8382ba0bb62
...
```
