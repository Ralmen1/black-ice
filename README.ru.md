[English](README.md) | **Русский**

# BLACK ICE

Многоагентный автономный SOC / DevOps-оркестратор с независимым ИИ-Присмотрщиком, HMAC-подписью одобрения команд, write-only хранилищем API-ключей и универсальным агентом сбора логов без сторонних зависимостей.

## Архитектура

Black ICE разделяет мониторинг и ремонт серверов между **4 специализированными ролями ИИ** от **4 независимых провайдеров** (все модели настраиваются прямо в веб-интерфейсе через OpenRouter):

```
Логи и метрики (POST /api/v1/ingest + локальный сборщик)
        │
        ▼
  [L0 Redactor]  - очищает секреты, токены, почты и ключи
        │
        ▼
  [L1 Сканер]    - фильтрует фоновый шум, выделяет реальные сбои
        │
        ▼
  [L2 Тактик]    - сопоставляет события между сервисами, отсекает ложные тревоги
        │
        ▼
  [L3 Стратег]   - read-only диагностика (SSH/локально) и подготовка плана правки
        │
        ▼
  [Присмотрщик]  - независимый аудит: APPROVE (HMAC-подпись) / REVISE / VETO
```

### Основные возможности

- **Безопасное выполнение команд:** `L3` не может запускать изменяющие команды через `run_readonly`. Любой изменяющий план требует HMAC-подписанного `APPROVE` от независимого `Присмотрщика` (или явного подтверждения владельца).
- **Режимы работы:** `SHADOW` (сухой прогон планов без изменений на серверах), `ACTIVE` (полное выполнение после `APPROVE`), `PAUSED`.
- **Write-only хранение секретов в UI:** добавление, ротация и удаление OpenRouter API Key, Ingest Token и настроек Telegram прямо в окне **Настройки**. Ключи сохраняются один раз на сервере и больше никогда не возвращаются в браузер.
- **Универсальный агент логов (`agent/black_ice_agent.py`):** чистый Python 3 без сторонних библиотек. Собирает любые файлы логов, статус systemd-сервисов и метрики CPU/RAM/Disk и отправляет на `POST /api/v1/ingest`.
- **Защита от зацикливания и слива бюджета:** дневной лимит расхода OpenRouter в USD, лимит стоимости одной ветки переговоров, явный протокол передачи хода `next_turn`, тихий аудит ответов `L3` и автоматическое сжатие контекста.
- **Интерфейс Arctic UI:** 5 тем оформления, сворачиваемые боковые панели, индикаторы активности ИИ, подсветка команд с копированием в 1 клик, полноширинная лента деятельности и умный скролл чата.

## Быстрый старт

### Вариант 1: Docker Compose

```bash
cp .env.example .env
# Обязательно задайте пароль администратора в .env:
# BLACK_ICE_ADMIN_PASSWORD=your-strong-password
cp nodes.example.json nodes.json
docker compose up -d --build
```

По умолчанию Docker Compose публикует порт только локально (`127.0.0.1:8787`; для внешнего доступа задайте `BLACK_ICE_BIND=0.0.0.0` и используйте обратный прокси).
Откройте `http://127.0.0.1:8787`, войдите с заданным паролем, нажмите на иконку **Настройки** (шестерёнка сверху) и добавьте свой ключ OpenRouter.

### Вариант 2: Python 3.11+

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp nodes.example.json nodes.json
uvicorn app.main:app --host 127.0.0.1 --port 8787
```

## Подключение удалённых серверов (агент логов)

1. В интерфейсе Black ICE откройте **Настройки -> Ingest Token** и нажмите **Сгенерировать новый токен** (показывается ровно один раз - скопируйте его).
2. На любом Linux-сервере запустите универсальный агент:

```bash
python3 agent/black_ice_agent.py \
  --server http://YOUR_BLACK_ICE_HOST:8787 \
  --token YOUR_INGEST_TOKEN \
  --node web-01 \
  --log nginx:/var/log/nginx/error.log \
  --log auth:/var/log/auth.log \
  --service nginx \
  --service docker
```

Или установите его как systemd-сервис одной командой:

```bash
sudo bash agent/install-agent.sh --server http://YOUR_BLACK_ICE_HOST:8787 --token YOUR_INGEST_TOKEN --node web-01
```

Также логи можно отправлять напрямую из любого приложения или скрипта на `POST /api/v1/ingest`:

```bash
curl -X POST http://YOUR_BLACK_ICE_HOST:8787/api/v1/ingest \
  -H "Content-Type: application/json" \
  -H "X-Ingest-Token: YOUR_INGEST_TOKEN" \
  -d '{"node_id":"api-01","items":[{"service":"backend","level":"ERROR","line":"Database connection timeout"}]}'
```

## Лицензия

AGPL-3.0 - подробнее в файле [LICENSE](LICENSE).
