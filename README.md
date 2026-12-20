# RLSGuard

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI Tests](https://github.com/Recep231/rlsguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Recep231/rlsguard/actions/workflows/ci.yml)
[![SARIF 2.1.0](https://img.shields.io/badge/output-table%20%7C%20JSON%20%7C%20SARIF-blueviolet)](#github-actions-sarif--code-scanning-entegrasyonu)

PostgreSQL ve Supabase projeleri için **Row Level Security (RLS)** güvenlik denetleyicisi. Hem canlı veritabanlarını salt-okunur bağlantı ve `ROLLBACK` korumalı rol simülasyonuyla denetler, hem de `.sql` migration dosyalarını gerçek PostgreSQL AST (`pglast`) üzerinden çevrimdışı tarar.

---

## Neden RLSGuard?

Supabase ve PostgREST mimarilerinde `anon` anahtarı doğrudan tarayıcıda (frontend) bulunur ve veritabanı güvenliğinin tek bariyeri PostgreSQL'in **Row Level Security (RLS)** katmanıdır. Bir tabloda RLS'in unutulması, geliştirme sırasında geçici yazılan `USING (true)` politikasının prod'a çıkması veya bir `UPDATE` politikasında `WITH CHECK` koşulunun atlanması; herhangi bir ziyaretçinin tek bir HTTP isteğiyle tüm tabloyu çekmesine (`SELECT`) ya da başka kullanıcılara ait kayıtların sahipliğini kendi üzerine geçirmesine (`UPDATE`) yol açar. **RLSGuard**, bu yapılandırma hatalarını hem CI aşamasında (`.sql` migration dosyalarından) hem de canlı veritabanında kanıtlı olarak yakalayıp kopyala-yapıştır SQL yamaları üretir.

---

## Kurulum

```bash
# GitHub üzerinden doğrudan kurulum
pip install git+https://github.com/Recep231/rlsguard.git

# Geliştirme ortamı için klonlayarak kurulum
git clone https://github.com/Recep231/rlsguard.git
cd rlsguard
pip install -e .[dev]
```

---

## Hızlı Başlangıç

### 1. Statik Migration Taraması (`scan` — Offline / CI)

Veritabanı bağlantısı gerektirmeden tek bir `.sql` şema dosyasını veya tüm migration klasörünü AST ile tarar:

```bash
# Tek dosya veya migration klasörü tarama
rlsguard scan ./supabase/migrations
rlsguard scan tests/demo_schema.sql

# JSON veya GitHub Code Scanning uyumlu SARIF çıktısı
rlsguard scan ./supabase/migrations -f json -o rls-report.json
rlsguard scan ./supabase/migrations -f sarif -o rls-report.sarif --fail-on high
```

### 2. Canlı Veritabanı Denetimi (`audit` — PostgreSQL / Supabase)

Veritabanına salt-okunur bağlanır, katalog tablolarını (`pg_tables`, `pg_policies`, `information_schema.views`, `pg_class.reloptions`) inceler ve `anon` / `authenticated` rollerini simüle ederek gerçek veri sızıntısını kanıtlar (`PROVEN`):

```bash
# Linux / macOS / Git Bash
export RLSGUARD_DATABASE_URL="postgresql://USER:PASSWORD@HOST:5432/postgres"
rlsguard audit

# Windows PowerShell
$env:RLSGUARD_DATABASE_URL = "postgresql://USER:PASSWORD@HOST:5432/postgres"
rlsguard audit --schema public
```

---

## Kural Kataloğu ve Otomatik SQL Yamaları

| Kural | Önem | Tespit Edilen Zafiyet | Üretilen SQL Yaması (`fixer.py`) |
|---|---|---|---|
| `RLS001` | **HIGH** | Tabloda Row Level Security kapalı (`rowsecurity = false`) | `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` (+ opsiyonel `FORCE`) |
| `RLS002` | **HIGH / CRITICAL** | `anon` veya `public` rolüne koşulsuz (`true` / `1=1`) erişim veren politika (yazma yetkisinde **CRITICAL**) | `DROP POLICY` + `authenticated` rolüne ve sahip kolonuna (`auth.uid()`) bağlı yeni `CREATE POLICY` |
| `RLS003` | **MEDIUM** | `UPDATE` veya `ALL` politikasında `WITH CHECK` koşulu eksik (sahiplik devri riski) | Mevcut `USING` koşulunu `WITH CHECK (...)` bloğuna yansıtan `DROP / CREATE POLICY` |
| `RLS004` | **HIGH** | Tabloda `user_id` / `owner_id` kolonu var ancak politikada `auth.uid()` veya `current_setting()` kontrolü yok | İlgili sahip kolonunu `(select auth.uid())` ile eşleştiren `DROP / CREATE POLICY` |
| `RLS005` | **HIGH** | View üzerinde `security_invoker = true` tanımlı değil (sahip yetkisiyle çalışıp alt tablo RLS'ini bypass eder) | `ALTER VIEW ... SET (security_invoker = true);` |

> **Risk Puanlaması:** Bulgular önem derecesine göre taban puan alır (`LOW=20`, `MEDIUM=45`, `HIGH=70`, `CRITICAL=90`). Canlı simülasyonda veri erişimi kanıtlanan (`PROVEN`) bulgular `+10` ek puan alır ve toplam proje risk skoru `0–100` ölçeğinde hesaplanır.

---

## Örnek Çıktılar

### 1. Tüm Kural Seti (`tests/demo_schema.sql`)

```text
$ rlsguard scan tests/demo_schema.sql
╭───────────────────────────────────────────────────────────────────────────────────╮
│ RLSGuard scan · tests/demo_schema.sql                                             │
│ Risk score: 96/100 (CRITICAL)   tables=7 policies=5 views=2   findings=7 proven=0 │
╰───────────────────────────────────────────────────────────────────────────────────╯
╭────────┬──────────┬───────┬──────────────────────────────────────────┬──────────────────────────┬─────────────────────────────────────────────────────────╮
│ Rule   │ Severity │ Score │ Target                                   │ Location                 │ Detail                                                  │
├────────┼──────────┼───────┼──────────────────────────────────────────┼──────────────────────────┼─────────────────────────────────────────────────────────┤
│ RLS002 │ CRITICAL │ 90    │ public.profiles [anyone can do anything] │ tests/demo_schema.sql:23 │ Policy 'anyone can do anything' (ALL) for role(s)       │
│        │          │       │                                          │                          │ [anon] uses an always-true condition, exposing every    │
│        │          │       │                                          │                          │ row to unauthenticated users.                           │
├────────┼──────────┼───────┼──────────────────────────────────────────┼──────────────────────────┼─────────────────────────────────────────────────────────┤
│ RLS001 │ HIGH     │ 70    │ public.audit_logs                        │ tests/demo_schema.sql:11 │ Table public.audit_logs has Row Level Security          │
│        │          │       │                                          │                          │ disabled; any role with table privileges (e.g. anon via │
│        │          │       │                                          │                          │ the Supabase API) can read/write all rows.              │
├────────┼──────────┼───────┼──────────────────────────────────────────┼──────────────────────────┼─────────────────────────────────────────────────────────┤
│ RLS001 │ HIGH     │ 70    │ public.invoices                          │ tests/demo_schema.sql:5  │ Table public.invoices has Row Level Security disabled;  │
│        │          │       │                                          │                          │ any role with table privileges (e.g. anon via the       │
│        │          │       │                                          │                          │ Supabase API) can read/write all rows.                  │
├────────┼──────────┼───────┼──────────────────────────────────────────┼──────────────────────────┼─────────────────────────────────────────────────────────┤
│ RLS002 │ HIGH     │ 70    │ public.products [catalog readable]       │ tests/demo_schema.sql:49 │ Policy 'catalog readable' (SELECT) for role(s) [public] │
│        │          │       │                                          │                          │ uses an always-true condition, exposing every row to    │
│        │          │       │                                          │                          │ unauthenticated users.                                  │
├────────┼──────────┼───────┼──────────────────────────────────────────┼──────────────────────────┼─────────────────────────────────────────────────────────┤
│ RLS004 │ HIGH     │ 70    │ public.messages [read messages]          │ tests/demo_schema.sql:43 │ Table has owner column 'user_id' but policy 'read       │
│        │          │       │                                          │                          │ messages' never compares it to auth.uid() or            │
│        │          │       │                                          │                          │ current_setting().                                      │
├────────┼──────────┼───────┼──────────────────────────────────────────┼──────────────────────────┼─────────────────────────────────────────────────────────┤
│ RLS005 │ HIGH     │ 70    │ public.invoice_totals                    │ tests/demo_schema.sql:52 │ View public.invoice_totals runs with its owner's        │
│        │          │       │                                          │                          │ privileges and bypasses RLS of underlying tables        │
│        │          │       │                                          │                          │ (security_invoker is not true).                         │
├────────┼──────────┼───────┼──────────────────────────────────────────┼──────────────────────────┼─────────────────────────────────────────────────────────┤
│ RLS003 │ MEDIUM   │ 45    │ public.posts [owner updates]             │ tests/demo_schema.sql:33 │ Policy 'owner updates' (UPDATE) has no WITH CHECK       │
│        │          │       │                                          │                          │ clause; updated rows are not validated, so ownership    │
│        │          │       │                                          │                          │ can be reassigned.                                      │
╰────────┴──────────┴───────┴──────────────────────────────────────────┴──────────────────────────┴─────────────────────────────────────────────────────────╯

Suggested fixes (copy & paste):
-- RLS002 public.profiles [anyone can do anything]
DROP POLICY IF EXISTS "anyone can do anything" ON "public"."profiles";
CREATE POLICY "anyone can do anything" ON "public"."profiles"
  AS PERMISSIVE FOR ALL TO authenticated
  USING ("user_id" = (select auth.uid()))
  WITH CHECK ("user_id" = (select auth.uid()));

-- RLS001 public.invoices
ALTER TABLE "public"."invoices" ENABLE ROW LEVEL SECURITY;

-- RLS004 public.messages [read messages]
DROP POLICY IF EXISTS "read messages" ON "public"."messages";
CREATE POLICY "read messages" ON "public"."messages"
  AS PERMISSIVE FOR SELECT TO authenticated
  USING ("user_id" = (select auth.uid()));

-- RLS005 public.invoice_totals
ALTER VIEW "public"."invoice_totals" SET (security_invoker = true);

-- RLS003 public.posts [owner updates]
DROP POLICY IF EXISTS "owner updates" ON "public"."posts";
CREATE POLICY "owner updates" ON "public"."posts"
  AS PERMISSIVE FOR UPDATE TO authenticated
  USING (owner_id = (SELECT auth.uid()))
  WITH CHECK (owner_id = (SELECT auth.uid()));
```

### 2. Gerçek Proje Taraması Örneği (`database/init/01_schema.sql`)

9 tablolu gerçek bir öğrenci koçluk platformu şemasında çalıştırıldığında RLS unutulan tüm tabloları (`users`, `payments`, `messages`, `exam_results` vb.) tek seferde yakalar:

<details>
<summary>Gerçek proje tarama çıktısını görüntüle (9 tablo / 9 bulgu)</summary>

```text
$ rlsguard scan database/init/01_schema.sql
╭───────────────────────────────────────────────────────────────────────────────╮
│ RLSGuard scan · database/init/01_schema.sql                                   │
│ Risk score: 78/100 (HIGH)   tables=9 policies=0 views=0   findings=9 proven=0 │
╰───────────────────────────────────────────────────────────────────────────────╯
╭────────┬──────────┬───────┬──────────────────────┬────────────────────────────────┬─────────────────────────────────────────────────────────╮
│ Rule   │ Severity │ Score │ Target               │ Location                       │ Detail                                                  │
├────────┼──────────┼───────┼──────────────────────┼────────────────────────────────┼─────────────────────────────────────────────────────────┤
│ RLS001 │ HIGH     │ 70    │ public.exam_results  │ database/init/01_schema.sql    │ Table public.exam_results has Row Level Security        │
│        │          │       │                      │                                │ disabled; any role with table privileges can read/write │
│        │          │       │                      │                                │ all rows.                                               │
│ RLS001 │ HIGH     │ 70    │ public.exams         │ database/init/01_schema.sql    │ Table public.exams has Row Level Security disabled...   │
│ RLS001 │ HIGH     │ 70    │ public.listings      │ database/init/01_schema.sql    │ Table public.listings has Row Level Security disabled...│
│ RLS001 │ HIGH     │ 70    │ public.messages      │ database/init/01_schema.sql    │ Table public.messages has Row Level Security disabled...│
│ RLS001 │ HIGH     │ 70    │ public.notifications │ database/init/01_schema.sql    │ Table public.notifications has RLS disabled...          │
│ RLS001 │ HIGH     │ 70    │ public.payments      │ database/init/01_schema.sql    │ Table public.payments has Row Level Security disabled...│
│ RLS001 │ HIGH     │ 70    │ public.requests      │ database/init/01_schema.sql    │ Table public.requests has Row Level Security disabled...│
│ RLS001 │ HIGH     │ 70    │ public.study_tasks   │ database/init/01_schema.sql    │ Table public.study_tasks has RLS disabled...            │
│ RLS001 │ HIGH     │ 70    │ public.users         │ database/init/01_schema.sql    │ Table public.users has Row Level Security disabled...   │
╰────────┴──────────┴───────┴──────────────────────┴────────────────────────────────┴─────────────────────────────────────────────────────────╯

Suggested fixes (copy & paste):
-- RLS001 public.payments
ALTER TABLE "public"."payments" ENABLE ROW LEVEL SECURITY;
-- RLS001 public.users
ALTER TABLE "public"."users" ENABLE ROW LEVEL SECURITY;
...
```

</details>

---

## Güvenlik Modeli ve Bilinen Sınırlar

- **Salt-Okunur Bağlantı ve `ROLLBACK` Garantisi (`audit`):** Canlı denetim bağlantıyı `conn.read_only = True` (`default_transaction_read_only`) ile açar. Rol simülasyonu sırasında `SET LOCAL ROLE anon` / `authenticated` ve sahte `request.jwt.claims` değerleri savepoint içinde çalıştırılır ve işlem sonunda her koşulda `ROLLBACK` yapılır.
- **Yazma Simülasyonu (`--probe-writes`):** Varsayılan olarak **kapalıdır**. Açıldığında `anon` rolüyle etkisiz `UPDATE t SET c = c` denemesi yapıp hemen `ROLLBACK` eder; ancak geri alınsa bile `BEFORE/AFTER UPDATE` tetikleyicileri ateşlenebileceği için üretim ortamında kapalı tutulmalıdır.
- **Neden `proven=0` Görünebilir?:**
  - Statik `scan` modunda veritabanına bağlanılmaz; çalışma zamanı `GRANT` yetkileri ve satır verisi bulunmadığı için `proven` her zaman `0` kalır.
  - Canlı `audit` modunda bir tablo tamamen boşsa (`0` satır) veya bağlanan kullanıcının `SET ROLE anon` yetkisi yoksa simülasyon satır döndürmez; bulgu yine de metadata üzerinden raporlanır.
- **İfade Analizi (`RLS002`):** Her zaman doğru olan koşullar (`true`, `1=1`, `'t'::boolean`) AST ayrıştırması sonrasında normalize edilmiş ifade üzerinden tespit edilir; çok katmanlı karmaşık SQL totolojilerinin tamamını kapsamaz.

---

## GitHub Actions (SARIF / Code Scanning) Entegrasyonu

Her Pull Request'te migration dosyalarını tarayıp bulguları doğrudan GitHub **Security → Code scanning** sekmesine göndermek için `.github/workflows/rlsguard.yml` oluşturun:

```yaml
name: RLSGuard Security Scan

on:
  push:
    branches: [main]
  pull_request:
    paths:
      - "supabase/migrations/**"
      - "**/*.sql"

permissions:
  contents: read
  security-events: write

jobs:
  rls-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install RLSGuard
        run: pip install git+https://github.com/Recep231/rlsguard.git

      - name: Scan SQL migrations (SARIF)
        run: rlsguard scan ./supabase/migrations -f sarif -o rlsguard.sarif --fail-on none

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: rlsguard.sarif

      - name: Enforce threshold (fail PR on HIGH/CRITICAL)
        run: rlsguard scan ./supabase/migrations --fail-on high --no-fixes
```

---

## Proje Yapısı

```text
rlsguard/
├── pyproject.toml              # Paket yapılandırması, bağımlılıklar ve `rlsguard` CLI giriş noktası
├── rlsguard/
│   ├── __init__.py             # Paket sürüm bilgisi
│   ├── __main__.py             # `python -m rlsguard` desteği
│   ├── cli.py                  # Typer tabanlı `audit` ve `scan` CLI komutları
│   ├── models.py               # Ortak veri modelleri (Snapshot, Table, Policy, View, Finding)
│   ├── rules.py                # RLS001–RLS005 kural motoru ve 0–100 risk puanlama algoritması
│   ├── fixer.py                # Bulgular için kopyalanabilir SQL yama üreticisi
│   ├── report.py               # Rich terminal tablosu, JSON ve SARIF 2.1.0 çıktı üreticisi
│   └── scanner/
│       ├── static.py           # pglast (libpg_query AST) tabanlı çevrimdışı .sql tarayıcı
│       └── live.py             # psycopg v3 salt-okunur metadata okuyucu + ROLLBACK rol simülatörü
└── tests/
    ├── demo_schema.sql         # RLS001–RLS005 zafiyetlerini ve güvenli örnekleri içeren test şeması
    └── test_rules.py           # Kural motoru, fixer ve JSON/SARIF çıktı birim testleri
```

---

## Testler ve Geliştirme

```bash
pytest -q
```

## Lisans

[MIT](LICENSE)
