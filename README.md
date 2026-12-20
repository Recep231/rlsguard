# RLSGuard

PostgreSQL ve Supabase projeleri için **Row Level Security (RLS)** güvenlik denetleyicisi. Hem canlı veritabanlarını salt-okunur bağlantı ve `ROLLBACK` korumalı rol simülasyonuyla denetler, hem de `.sql` migration dosyalarını PostgreSQL AST (`pglast`) üzerinden çevrimdışı tarar.

## Kurulum

```bash
pip install -e .[dev]
```

## Kullanım

### 1. Statik Migration Taraması (Offline / CI)

Veritabanı bağlantısı gerektirmeden `.sql` dosyalarını veya migration klasörünü tarar:

```bash
# Tek dosya veya migration klasörü tarama
rlsguard scan ./supabase/migrations

# Demo şema üzerinde test
rlsguard scan tests/demo_schema.sql

# JSON veya GitHub Code Scanning uyumlu SARIF çıktısı
rlsguard scan ./migrations -f json -o report.json
rlsguard scan ./migrations -f sarif -o report.sarif
```

### 2. Canlı Veritabanı Denetimi (PostgreSQL / Supabase)

Salt-okunur bağlantı açar ve `anon` / `authenticated` rollerini simüle ederek (`ROLLBACK` garantili) veri sızıntısını kanıtlar (`PROVEN`):

```bash
# Ortam değişkeni ile (önerilen)
$env:RLSGUARD_DATABASE_URL = "postgresql://USER:PASSWORD@HOST:5432/postgres"
rlsguard audit

# Veya doğrudan URL vererek
rlsguard audit "postgresql://USER:PASSWORD@HOST:5432/postgres" --schema public
```

## Kurallar

| Kod | Önem | Açıklama |
|---|---|---|
| `RLS001` | High | Tabloda Row Level Security kapalı (`DISABLE ROW LEVEL SECURITY`) |
| `RLS002` | High / Critical | `anon` veya `public` rolüne koşulsuz (`true`) erişim veren politika |
| `RLS003` | Medium | `UPDATE` / `ALL` politikasında `WITH CHECK` koşulu eksik |
| `RLS004` | High | `user_id` / `owner_id` kolonu `auth.uid()` veya `current_setting()` ile doğrulanmıyor |
| `RLS005` | High | View üzerinde `security_invoker = true` tanımlı değil (RLS bypass riski) |

Her bulgu için kopyalanıp uygulanabilir `ALTER TABLE`, `ALTER VIEW` veya `DROP / CREATE POLICY` SQL yaması otomatik üretilir.

## Testler

```bash
pytest -q
```
