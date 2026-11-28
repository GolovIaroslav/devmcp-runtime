# DevMCP Runtime

DevMCP Runtime — локальный MCP-сервер для программирования. Через него
MCP-клиент (ChatGPT в Developer Mode, десктопный MCP-клиент или ваш скрипт)
читает файлы, применяет патчи, запускает команды и тесты и смотрит Git в
проектах на вашем компьютере.

Проект вырос из форка
[xyTom/coding-tools-mcp](https://github.com/xyTom/coding-tools-mcp) и не
связан с OpenAI.

## Возможности

- Поиск Git-репозиториев в разрешённых папках и выбор активного проекта.
- Патчи с предпросмотром, проверкой исходного состояния и откатом при ошибке.
- Команды и фоновые задачи с ограниченным выводом.
- Git-инструменты в пределах выбранного репозитория.
- Режимы: PLAN только читает, BUILD (по умолчанию) работает с правами вашего
  пользователя.
- Локальный журнал действий без секретов и админ-панель на `127.0.0.1`.

## Быстрый старт

Нужны Linux, Python 3.11+ и Git. Клиент туннеля нужен только для ChatGPT.

```bash
uv tool install git+https://github.com/GolovIaroslav/devmcp-runtime.git
devmcp setup --workspace /абсолютный/путь/к/проекту --no-tunnel
devmcp doctor
devmcp status
devmcp ui
```

MCP-сервер слушает `127.0.0.1:47157`, панель открывается на
`http://127.0.0.1:47158`. Команда `devmcp service` ставит systemd-юниты
пользователя, чтобы сервер стартовал вместе с сессией.

Подробнее: [docs/ru/INSTALL.md](docs/ru/INSTALL.md),
[docs/ru/CONFIGURATION.md](docs/ru/CONFIGURATION.md).

## ChatGPT

ChatGPT подключается к локальному серверу через Developer Mode и клиент
Secure MCP Tunnel. Шаги и требования к тарифу описаны в
[docs/ru/CHATGPT.md](docs/ru/CHATGPT.md).

Подтверждения действий настраиваются в самом ChatGPT (`Always ask`,
`Any changes`, `Important actions`, `Never ask`). У DevMCP свой режим
PLAN/BUILD, и выключить запросы ChatGPT он не может. `Never ask` ставьте
только для своего сервера, которому доверяете.

## Граница безопасности

В режиме BUILD клиент получает тот же доступ к файлам, окружению и сети, что
и пользователь, от которого запущен DevMCP. Выбранный проект задаёт рабочую
папку и область Git-инструментов, но не изолирует файлы. Для работы только на
чтение используйте PLAN, для настоящей изоляции — контейнер или ВМ. См.
[docs/ru/SECURITY.md](docs/ru/SECURITY.md) и
[docs/ru/PERMISSIONS.md](docs/ru/PERMISSIONS.md).

## Статус

Бета, версия `0.1.0-beta.1`. Основная платформа — Linux, Windows работает,
но тестируется меньше.

## Лицензия

Apache-2.0. См. [LICENSE](LICENSE), [NOTICE](NOTICE) и
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
