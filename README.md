<p align="center">
  <img src="docs/banner.png" alt="TG Username Checker" width="100%">
</p>

<h1 align="center">TG Username Checker</h1>

<p align="center">
  Быстрый чекер юзернеймов Telegram через Fragment.com с веб-интерфейсом, прокси-пулом, TCP Kill Switch и SQLite одним бинарником на Go
</p>

<p align="center">
  <a href="https://github.com/txsqlgit/tg-username-checker/actions/workflows/ci.yml"><img src="https://github.com/txsqlgit/tg-username-checker/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/txsqlgit/tg-username-checker/releases/latest"><img src="https://img.shields.io/github/v/release/txsqlgit/tg-username-checker?color=10b981" alt="Release"></a>
  <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+">
  <img src="https://img.shields.io/badge/SQLite-Pure--Go%20WAL-003B57?logo=sqlite&logoColor=white" alt="SQLite Pure-Go WAL">
  <img src="https://img.shields.io/badge/Web%20UI-Zero%20Node.js%20%2F%20SSE-38bdf8" alt="Zero Node.js Web UI">
  <img src="https://img.shields.io/badge/Proxy-TCP%20Kill%20Switch-10b981" alt="Proxy TCP Kill Switch">
</p>

<p align="center">
  <a href="https://codespaces.new/txsqlgit/tg-username-checker"><img src="https://github.com/codespaces/badge.svg" alt="Open in GitHub Codespaces"></a>
</p>

---

Один бинарник запускает HTTP-сервер с русскоязычным интерфейсом и стримом событий через SSE. Node.js, сборщики, внешние CDN и CGo не нужны. Вся история проверок лежит в локальном SQLite, а экспорт обновляется атомарно.

## Возможности

| Возможность | Как работает |
| --- | --- |
| **Скорость на Go** | Асинхронный пул горутин (`1–30`), jitter, экспоненциальный backoff и очередь повторов без блокировок при массовых `429`. |
| **7-этапная fail-closed проверка + Fragment Oracle (v1.4.0)** | Конвейер `Fragment → t.me → t.me/s/ → nft.fragment.com → Peer API (searchStarsRecipient) → Owners History (getOwnersHistory) → Offer Oracle (initOfferRequest)` через один и тот же прокси-клиент и Kill Switch без аккаунта, плюс локальный фильтр системно зарезервированных имён/маршрутов Telegram и предупреждение `*bot`. Отсеивает скрыто занятые, зарезервированные и заблокированные имена, которые выглядят пустыми на `t.me`. Кандидаты, прошедшие все этапы, получают бейдж `7/7` (`6/6` для 4-символьных). |
| **Proxy Kill Switch** | В режимах прокси сетевой `killSwitchDialer` обрывает любое соединение мимо заданного `host:port` (DNS резолвится удалённо через HTTP `CONNECT`, SOCKS4a или SOCKS5). При нуле живых прокси движок останавливает скан и отказывает в `Rescan`, не трогая основной IP. |
| **Адаптивный менеджер прокси (50+ живых)** | Три режима: `Direct`, свой `.txt` (`ip:port`, `scheme://ip:port`, `scheme://user:pass@ip:port`, `user:pass@ip:port`, `ip:port:user:pass`, bracketed IPv6) и параллельная загрузка из 9 проверенных анонимных/elite источников (Proxmint, Monosans, ProxyScrape v4, HideIP, Proxifly, IPLocate) с приоритизацией по качеству. Адаптивный pre-flight (280 воркеров, быстрый TCP-таймаут, оба хоста `fragment.com` и `t.me`, защита от captive portal) набирает целевое число живых прокси (по умолчанию `60`) и сразу останавливается. Карантин: 2 подряд `403`/`429`/soft-block или 3 подряд сетевых ошибки. |
| **Валидатор и генератор** | Строгие правила Telegram (5–32 символа, опционально 4-символьные имена только для Fragment), очистка `@`, пробелов, запятых и дублей. Генератор читаемых `cv`/`vc`/`mixed` ников умеет пропускать уже проверенные. |
| **SQLite WAL, очистка и экспорт** | Хранит историю в `data/history.db` (`modernc.org/sqlite`, WAL). В каждой строке таблицы есть ссылки на `Fragment` и `t.me`, кнопка `Rescan` перепроверяет одно имя и пересчитывает счётчики, а `Очистить поле` и `Очистить историю` (`POST /api/results/clear`) сбрасывают ввод или всю историю вместе с `available.txt`, `results.csv` и `results.json`. |

## Быстрый старт

### 1. Готовый бинарник (без установки Go)

Скачайте сборку под свою ОС из раздела [Releases](https://github.com/txsqlgit/tg-username-checker/releases/latest):

- Windows: `tg-username-checker-windows-amd64.exe`
- Linux: `tg-username-checker-linux-amd64`
- macOS (Apple Silicon): `tg-username-checker-darwin-arm64`

Контрольные суммы лежат рядом в `SHA256SUMS.txt`. Запустите файл и откройте `http://localhost:8000` (сервер слушает `0.0.0.0:8000`).

На Linux и macOS сначала выдайте право на запуск:

```bash
chmod +x ./tg-username-checker-*
./tg-username-checker-*
```

### 2. Локальная сборка из исходников

Понадобится Go 1.26+.

Windows (PowerShell):

```powershell
go build -o bin/tg-checker.exe ./cmd/server
.\bin\tg-checker.exe
```

Linux и macOS:

```bash
go build -o bin/tg-checker ./cmd/server
./bin/tg-checker
```

### 3. GitHub Codespaces

Нажмите кнопку **Open in GitHub Codespaces** вверху страницы. Контейнер сам соберёт `bin/tg-checker` по `.devcontainer/devcontainer.json` и пробросит порт `8000`. Останется выполнить:

```bash
./bin/tg-checker
```

> Не запускайте в Codespaces сканирование с высокой параллельностью в режиме `Direct`: это грозит баном IP и нарушением правил платформы. Интерфейс предупредит при `concurrency > 5` в режиме `Direct` или в среде Codespaces.

## Переменные окружения

Все настройки необязательны:

| Переменная | По умолчанию | Назначение |
| --- | --- | --- |
| `HOST` | `0.0.0.0` | Адрес прослушивания |
| `PORT` | `8000` | Порт HTTP-сервера |
| `DATA_DIR` | `data` | Каталог базы SQLite (`history.db`) |
| `EXPORT_DIR` | `exports` | Каталог экспортов (`available.txt`, `results.csv`, `results.json`) |

## Как работает проверка в v1.4.0 и честное ограничение Telegram

Каждое имя проходит до семи сетевых этапов через один и тот же HTTP-клиент (один прокси, TCP Kill Switch, удалённый DNS, `Jar: nil`, без авторизации) и локальный фильтр системного резерва:

1. `fragment.com/username/{u}` проверяет HTTP-статусы (`429`, `403`, `503`), маркеры Cloudflare, пустые страницы soft rate-limit и HTML. На редиректах `/?query=` изолируется строка `data-username="@{u}"` (с резервным точным поиском по `href="/username/{u}"`), а строки `data-later="1"` (`Coming soon`) сразу переводятся в `AUCTION`. Дальше идут только имена со статусом `AVAILABLE`.
2. `t.me/{u}` ищет любые признаки живого профиля (`tgme_page_title`, `tgme_page_extra`, фото, галочку верификации, `og:title`, `og:image`, `og:description`, описание). Страницы-ловушки вроде `t.me/ton`, captive portal и ошибки сети не проходят как свободные.
3. `t.me/s/{u}` проверяет публичный превью канала без авторедиректов. Ответ `200` с разметкой канала переводит имя в `TAKEN`, а чужой редирект считается ошибкой.
4. `nft.fragment.com/username/{u}.json` ловит выпущенные коллекционные TON NFT. На `404` проверка переходит к этапам 5–7.
5. `fragment.com/api?hash=...` (`method=searchStarsRecipient`) без аккаунта Telegram проверяет наличие живого пользователя, канала, бота, группы или аккаунта с ограниченными подарками (`can't gift`).
6. `fragment.com/api?hash=...` (`method=getOwnersHistory&type=1`) — чисто read-only проверка истории аукциона/NFT (`ok: true` → `SOLD`) и валидности аукциона (`Auction invalid` → не-ретраимый `BLOCKED / ORACLE`).
7. `fragment.com/api?hash=...` (`method=initOfferRequest&type=1`, только для выживших 5+-символьных кандидатов) — безаккаунтный оракул Fragment: отсеивает оффер-доступные занятые имена (`req_id` → `TAKEN`) и скрыто зарезервированные/забаненные/waitlist-имена (`Username invalid` → не-ретраимый `BLOCKED / ORACLE`). Оставшиеся кандидаты проходят локальный фильтр системных маршрутов и получают `AVAILABLE` с бейджем `7/7` (`6/6` для 4-символьных).

Этапы 5–7 используют только временную анонимную CSRF-cookie `stel_ssid` от `GET /stars/buy` строго без редиректов (`ErrUseLastResponse`), отдельно на каждый прокси, и никогда не передают её на `t.me` или `nft.fragment.com`.

Ограничения без Telegram-аккаунта:

- Бесплатная регистрация 4-символьных юзернеймов в Telegram невозможна. Такие имена доступны только через аукцион или покупку на Fragment.
- Имена, оканчивающиеся на `bot` (5+ символов), можно зарегистрировать только для ботов через `@BotFather`, но не для личных профилей или каналов.
- Без авторизованного запроса MTProto `account.checkUsername` свежий кулдаун или приватный серверный резерв всё ещё могут отличаться от финальной доступности. Кандидат `7/7` отсеивает подавляющее большинство скрыто недоступных имён без аккаунтов Telegram, но финальную регистрацию всё равно подтверждает сам Telegram.
- Fragment может одновременно отдавать `Sold` и метку `BANNED`. Парсер сохраняет такой результат как `SOLD` с пометкой `Sold / BANNED`. Самостоятельный бан Fragment не отправляется на повтор и не отправляет здоровый прокси в карантин.

## Прокси и безопасность

- `Direct` отправляет запросы напрямую на `fragment.com`. Держите параллельность низкой (`1–3`) и оставляйте jitter `300–800 мс`.
- `Свой .txt` принимает текст или файл `.txt`. Парсер отклоняет локальные, loopback, unspecified, link-local, multicast адреса и числовые/hex/octal обходы IPv4 (`127.*`, `0.0.0.0`, `localhost`, `localhost.`, `::1`, `::`, `::ffff:127.0.0.1`, `0x7f000001`, `0177.0.0.1`, `2130706433`). Логин и пароль маскируются в интерфейсе, логах, API и экспортах (`scheme://***@host:port`).
- `GitHub списки` параллельно подтягивает прокси из 9 проверенных источников (Proxmint elite, Monosans HTTP/SOCKS5/SOCKS4, ProxyScrape v4 elite/SOCKS5, HideIP, Proxifly, IPLocate), приоритизирует лучшие источники и адаптивно проверяет оба хоста (`fragment.com` + `t.me`) до набора целевого числа живых прокси (по умолчанию `60`).
- HTTP-клиент работает со строгим TLS (`MinVersion: TLS 1.2`, проверка сертификатов включена), `Jar: nil` и не передаёт учётные данные прокси или токены авторизации ни на один домен. Анонимная CSRF-cookie `stel_ssid` используется изолированно только для этапов 5–7 `POST /api?hash=` на Fragment с запретом редиректов и никогда не уходит на `t.me` или `nft.fragment.com`.
- Proxy Kill Switch активен в режимах `Свой .txt` и `GitHub списки`. Состояние защиты показывает бейдж в разделе прокси.
- Экспорт `results.csv` нейтрализует формулы Excel (`=`, `+`, `-`, `@`, `\t`, `\r`) во всех строковых полях, включая невалидные `@`-имена. Веб-интерфейс строит динамический DOM через `document.createElement` и `textContent` без `innerHTML`.

## Проверки и тесты

Linux, macOS и Codespaces (требуется CGo и `gcc` для детектора гонок):

```bash
go vet ./...
go test -race -count=1 ./...
```

Windows без установленного `gcc`:

```powershell
go vet ./...; go test -count=1 ./...
```

## Атрибуция

Список бесплатных прокси [Proxmint Free Proxy List](https://github.com/proxmint/free-proxy-list) распространяется под лицензией **CC BY 4.0**. При переиспользовании сборки с этим источником сохраняйте указание авторства и ссылку на репозиторий и лицензию [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Безопасность и отчёты об уязвимостях

Не открывайте публичные issue для уязвимостей. Порядок приватного репорта описан в [SECURITY.md](SECURITY.md).
