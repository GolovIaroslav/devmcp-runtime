"""Host-side, no-input screen guidance commands used only by delegated AGY.

This is NOT an OS sandbox. A workspace-local AGY PreToolUse hook gates the
agent's tools for this one workflow, keeping desktop input under user control.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SHOTGUIDE = Path.home() / "Documents/projects/shotguide/shotguide.py"
SYSTEM_PYTHON = (
    Path("/usr/bin/python3")
    if Path("/usr/bin/python3").is_file()
    else Path(sys.executable)
)
TOOLS = {"read_file", "view_file", "run_command"}
IMAGE_FILES = {"before.png", "overlay.png"}
SESSION_ENV = "DEVMCP_AGY_GUIDE_SESSION"


def _run_dir() -> Path:
    value = os.environ.get("DEVMCP_AGY_GUIDE_RUN_DIR", "")
    path = Path(value)
    if not value or not path.is_absolute() or not path.is_dir():
        raise ValueError("Missing guided-run directory")
    return path.resolve(strict=True)


def _guide_command() -> str:
    return f"{SYSTEM_PYTHON} {Path(__file__).resolve()}"


def _valid_marks(data: Any) -> bool:
    if not isinstance(data, list) or not 2 <= len(data) <= 3:
        return False
    types = [item.get("type") for item in data if isinstance(item, dict)]
    if len(types) != len(data) or "arrow" not in types or "text" not in types:
        return False
    if len(set(types)) != len(types) or any(
        t not in {"arrow", "text", "rect"} for t in types
    ):
        return False
    fields = {
        "arrow": {"x", "y", "x2", "y2", "type"},
        "rect": {"x", "y", "w", "h", "type"},
        "text": {"x", "y", "text", "type", "fontSize"},
    }
    for item in data:
        kind = item["type"]
        if not set(item).issubset(fields[kind]):
            return False
        required = {
            "arrow": ("x", "y", "x2", "y2"),
            "rect": ("x", "y", "w", "h"),
            "text": ("x", "y", "text"),
        }[kind]
        if any(key not in item for key in required):
            return False
        for key, value in item.items():
            if key in {"x", "y", "x2", "y2", "w", "h", "fontSize"}:
                if type(value) is not int or not -10000 <= value <= 10000:
                    return False
        if kind == "text" and (
            not isinstance(item["text"], str)
            or not 1 <= len(item["text"]) <= 100
            or any(ord(ch) < 32 for ch in item["text"])
        ):
            return False
        if kind == "text" and not 14 <= item.get("fontSize", 26) <= 45:
            return False
        if kind == "rect" and (item["w"] <= 0 or item["h"] <= 0):
            return False
    return True


def _allowed_command(cmd: str, *, session: bool = False) -> bool:
    """Constrain the entire shell string, including quoting and metacharacters."""
    prefix = re.escape(_guide_command())
    if re.fullmatch(prefix + r" (?:status|capture)", cmd):
        return True
    if session and re.fullmatch(
        prefix + r" (?:finish|wait-change (?:[1-9]|[1-5][0-9]|60))", cmd
    ):
        return True
    match = re.fullmatch(prefix + r" show-and-capture '([^']{1,1500})'", cmd)
    if not match:
        return False
    try:
        marks = json.loads(match.group(1))
    except (json.JSONDecodeError, ValueError):
        return False
    return _valid_marks(marks)


def policy(payload: dict[str, Any], run_dir: Path) -> dict[str, str]:
    tool = payload.get("toolCall")
    if not isinstance(tool, dict):
        return {"decision": "deny", "reason": "Malformed AGY tool call"}
    name = tool.get("name")
    args = tool.get("args")
    session = os.environ.get(SESSION_ENV) == "1"
    if session and name in {"web_search", "google_search", "search_web"}:
        query = (args or {}).get("query") if isinstance(args, dict) else None
        allowed = (
            isinstance(query, str)
            and 3 <= len(query) <= 180
            and not any(ch in query for ch in "\n\r@")
        )
        return {
            "decision": "allow" if allowed else "deny",
            "reason": "Public UI documentation lookup"
            if allowed
            else "Unsafe search request",
        }
    if not isinstance(args, dict) or name not in TOOLS:
        return {"decision": "deny", "reason": "Visual guide disallows unrelated tools"}
    if name == "run_command":
        cmd = args.get("CommandLine")
        allowed = isinstance(cmd, str) and _allowed_command(cmd, session=session)
    else:
        raw = args.get("Path") or args.get("AbsolutePath")
        allowed = (
            isinstance(raw, str)
            and Path(raw).is_absolute()
            and Path(raw).name in IMAGE_FILES
            and Path(raw).resolve() == run_dir / Path(raw).name
        )
    return {
        "decision": "allow" if allowed else "deny",
        "reason": "Allowed desktop screenshot/annotation"
        if allowed
        else "Guidance is read-only; mouse/keyboard, arbitrary shell and file tools are disabled",
    }


def prepare_workspace(base: Path) -> Path:
    check = subprocess.run(
        [str(SYSTEM_PYTHON), "-c", "import PIL"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    if check.returncode != 0:
        raise RuntimeError(
            f"Guidance verification requires Pillow in {SYSTEM_PYTHON}; "
            "no AGY process was started"
        )
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    hooks_dir = base / ".agents"
    hooks_dir.mkdir(mode=0o700, exist_ok=True)
    hook_path = hooks_dir / "hooks.json"
    if hook_path.is_symlink():
        raise ValueError("Guidance hook path cannot be a symlink")
    cfg = {
        "devmcp-guidance-only": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"{shlex.quote(sys.executable)} {shlex.quote(str(Path(__file__).resolve()))} hook",
                            "timeout": 5,
                        }
                    ],
                }
            ]
        }
    }
    # Only this dedicated workspace is written; no global AGY configuration.
    tmp = hooks_dir / "hooks.json.new"
    tmp.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, hook_path)
    return base


def guided_prompt(goal: str, run_dir: Path) -> str:
    tool = _guide_command()
    return (
        "Ты оператор ОДНОЙ визуальной подсказки на текущем экране KDE. "
        "НЕ нажимай кнопки, НЕ двигай мышь, НЕ переключай окна, НЕ открывай сайты, "
        "НЕ меняй файлы. Для защиты ввода разрешены только вызовы указанных команд "
        "и чтение двух PNG через read_file. Не исследуй конфигурацию или код Shotguide.\n"
        "1. Вызови run_command со СТРОГО такой строкой (без shell-комбинаций):\n"
        f"{tool} capture\n"
        f"2. Вызови read_file с Path={run_dir / 'before.png'}; это ИЗОБРАЖЕНИЕ, "
        "посмотри его визуально. Если нужный элемент не виден, ответь NOT_VISIBLE "
        "и закончи без стрелки. Не ищи элемент через OCR, браузер или GUI-автоматизацию.\n"
        "3. Найди глобальные координаты элемента по PNG. Вызови run_command ОДИН раз:\n"
        f"{tool} show-and-capture '<JSON>'\n"
        "ЗАМЕНИ <JSON> на однострочный массив JSON с ОБЯЗАТЕЛЬНЫМИ arrow и text "
        "(и необязательной rect). Поля arrow: type,x,y,x2,y2. "
        "Наконечник x2,y2 указывает точно на кнопку. "
        "Поля text: type,x,y,text,fontSize; подпись на русском. "
        "Используй значения x,y в пикселях исходного изображения. "
        "Пример формы, НЕ координат: "
        """[{"type":"arrow","x":0,"y":0,"x2":0,"y2":0},"""
        """{"type":"text","x":0,"y":0,"text":"Шаг 1: Нажми сюда","fontSize":26}]"""
        "\n4. После команды прочитай PNG через read_file: "
        f"{run_dir / 'overlay.png'}. Проверь по изображению текст и стрелку, "
        "а по JSON команды — visual_confirmed=true и count>=2. "
        "Если подтверждения нет, сообщи FAILURE, не выдумывай успех. "
        "Верни краткий результат и остановись; следующий шаг начнёт ChatGPT "
        "после изменения экрана пользователем. Никаких циклов ожидания.\n"
        "ЗАДАЧА НА ЭТОМ ЭКРАНЕ: " + goal
    )


def guided_session_prompt(goal: str, run_dir: Path) -> str:
    """Delegate the complete sequence to one no-input AGY process."""
    tool = _guide_command()
    return (
        "Ты самостоятельный визуальный проводник пользователя по GUI KDE. "
        "Получаешь ЦЕЛЬ ЦЕЛИКОМ, ведёшь человека до результата за ОДНУ сессию. "
        "Мышь, клавиатура, окна, браузер и файлы пользователя НЕ трогай: "
        "пользователь нажимает сам. Работай быстро и кратко.\n"
        "Повторяй до достижения цели (не более 15 шагов):\n"
        f"1) Вначале run_command: {tool} capture, затем read_file "
        f"Path={run_dir / 'before.png'}. На следующих шагах новый before.png "
        "получишь от wait-change, без повторного capture.\n"
        "2) По КАРТИНКЕ выбери видимую кнопку на пути к цели. Если кнопки "
        "нет, не выдумывай её. Для публичной справки можно использовать "
        "доступный web_search/google_search, если он есть; НЕ передавай "
        "скриншоты или персональные данные в поиск.\n"
        f"3) run_command: {tool} show-and-capture '<JSON>' с однострочным "
        "JSON-массивом из arrow (type,x,y,x2,y2), text (type,x,y,text,fontSize) "
        "и необязательного rect (type,x,y,w,h). Значения координат в пикселях "
        "PNG; x2,y2 — наконечник на кнопке. Подпись короткая, НА РУССКОМ. "
        "Пример формы: "
        """'[{"type":"arrow","x":0,"y":0,"x2":100,"y2":100},"""
        """{"type":"text","x":0,"y":40,"text":"Нажми сюда","fontSize":26}]'"""
        " (координаты примера не применяй).\n"
        "4) Проверь JSON результата show-and-capture: count>=2, "
        "visual_confirmed=true, arrow_visible=true, text_visible=true. "
        "Команда уже независимо сверила исходный PNG с PNG наложения "
        "по пикселям. НЕ читай overlay.png второй раз — это задерживает "
        "переход. Если проверка успешна, НЕ перерисовывай ту же стрелку.\n"
        f"5) run_command: {tool} wait-change 45. Команда сама сохраняет "
        "стрелку видимой и ждёт, пока человек нажмёт. Когда changed=true, "
        f"read_file Path={run_dir / 'before.png'} и возврат к шагу 2. "
        "Когда changed=false, повтори wait-change (не заканчивай сессию).\n"
        "6) Когда на свежем before.png явно виден ИТОГОВЫЙ УСПЕХ, "
        f"вызови run_command: {tool} finish, ответь DONE_VERIFIED и закончи. "
        "Если по снимкам успех не подтверждается, честно сообщи UNRESOLVED "
        "без finish. Не выдавай обычную показанную стрелку за завершение.\n"
        "ПОЛНАЯ ЦЕЛЬ: " + goal
    )


def _shotguide(*argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(SYSTEM_PYTHON), str(SHOTGUIDE), *argv],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )


def _pixel_visible(before: Path, after: Path, arrow: dict[str, Any]) -> bool:
    """Check that cyan overlay pixels appeared along the requested arrow."""
    try:
        from PIL import Image

        with Image.open(before) as a, Image.open(after) as b:
            if a.size != b.size:
                return False
            first = a.convert("RGB")
            second = b.convert("RGB")
            x, y, x2, y2 = (arrow[k] for k in ("x", "y", "x2", "y2"))
            seen = 0
            for t in (0.25, 0.5, 0.75):
                cx = round(x + (x2 - x) * t)
                cy = round(y + (y2 - y) * t)
                for xx in range(max(0, cx - 5), min(second.width, cx + 6)):
                    for yy in range(max(0, cy - 5), min(second.height, cy + 6)):
                        r, g, blue = second.getpixel((xx, yy))
                        if r <= 65 and g >= 175 and blue >= 190:
                            br, bg, bb = first.getpixel((xx, yy))
                            if abs(br - r) + abs(bg - g) + abs(bb - blue) > 65:
                                seen += 1
            return seen >= 8
    except (OSError, ImportError, ValueError):
        return False


def _text_visible(before: Path, after: Path, mark: dict[str, Any]) -> bool:
    """Check that rendered white text changes pixels in its known location."""
    try:
        from PIL import Image

        with Image.open(before) as a, Image.open(after) as b:
            if a.size != b.size:
                return False
            old, new = a.convert("RGB"), b.convert("RGB")
            x, y = mark["x"], mark["y"]
            size = mark.get("fontSize", 26)
            changed = 0
            for xx in range(max(0, x), min(new.width, x + 190), 2):
                for yy in range(max(0, y - size), min(new.height, y + 4), 2):
                    first, second = old.getpixel((xx, yy)), new.getpixel((xx, yy))
                    if sum(abs(first[i] - second[i]) for i in range(3)) >= 100:
                        changed += 1
            return changed >= 12
    except (OSError, ImportError, ValueError):
        return False


def _screen_changed(baseline: Path, current: Path, arrow: dict[str, Any]) -> bool:
    """Detect a substantial UI change near the pointed-at control, not cursor noise."""
    try:
        from PIL import Image, ImageChops, ImageStat

        with Image.open(baseline) as previous, Image.open(current) as latest:
            if previous.size != latest.size:
                return True
            x, y = arrow["x2"], arrow["y2"]
            width, height = previous.size
            roi = (
                max(0, x - 340),
                max(0, y - 260),
                min(width, x + 340),
                min(height, y + 260),
            )
            if roi[2] - roi[0] < 50 or roi[3] - roi[1] < 50:
                return False
            old = previous.crop(roi).convert("RGB")
            new = latest.crop(roi).convert("RGB")
            difference = ImageChops.difference(old, new).convert("L")
            # A moving pointer (~400 px) is well below this threshold;
            # an opening menu or window transition changes thousands.
            mask = difference.point(lambda value: 255 if value >= 48 else 0)
            return ImageStat.Stat(mask).mean[0] / 255 >= 0.018
    except (OSError, ImportError, ValueError, KeyError):
        return False


def wait_for_user_change(run_dir: Path, seconds: int) -> dict[str, Any]:
    """Keep the annotation visible and watch screenshots without touching input."""
    marks = json.loads((run_dir / "marks.json").read_text(encoding="utf-8"))
    arrow = next(item for item in marks if item["type"] == "arrow")
    reference = run_dir / "overlay.png"
    if not reference.is_file():
        raise ValueError("No verified annotation to wait on")
    deadline = time.monotonic() + seconds
    last_show = float("-inf")
    successive = 0
    candidate = run_dir / "watch.png"
    while time.monotonic() < deadline:
        now = time.monotonic()
        if now - last_show >= 5:
            _shotguide("show", "--json", json.dumps(marks, ensure_ascii=False))
            last_show = now
        _shotguide("capture", str(candidate))
        successive = (
            successive + 1 if _screen_changed(reference, candidate, arrow) else 0
        )
        if successive >= 2:
            _shotguide("clear")
            _shotguide("capture", str(run_dir / "before.png"))
            state_path = run_dir / "state.json"
            state = json.loads(state_path.read_text(encoding="utf-8"))
            state["transitions"] += 1
            state_path.write_text(json.dumps(state), encoding="utf-8")
            candidate.unlink(missing_ok=True)
            return {
                "changed": True,
                "transitions": state["transitions"],
                "captured": str(run_dir / "before.png"),
            }
        time.sleep(0.7)
    candidate.unlink(missing_ok=True)
    return {"changed": False, "timeout_seconds": seconds}


def collect_guidance_summary(run_dir: Path) -> tuple[dict[str, Any], bool]:
    """Return only numeric/boolean evidence; never retain screenshot filenames."""
    try:
        evidence = json.loads((run_dir / "evidence.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        evidence = {}
    try:
        state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        state = {}
    try:
        finished = json.loads((run_dir / "finished.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        finished = {}
    if not evidence and not state and not finished:
        return {}, False
    summary = {
        key: evidence[key]
        for key in (
            "count",
            "visual_confirmed",
            "arrow_visible",
            "text_visible",
            "has_text",
        )
        if key in evidence
    }
    summary["steps"] = state.get("steps", 0)
    summary["transitions"] = state.get("transitions", 0)
    summary["render_count"] = state.get("render_count", 0)
    summary["images_retained"] = False
    return summary, finished.get("agent_confirmed") is True


def guide_cli(action: str, marks_json: str | None = None) -> int:
    run_dir = _run_dir()
    try:
        if action == "status":
            print(_shotguide("status").stdout.strip())
        elif action == "capture":
            before = run_dir / "before.png"
            _shotguide("capture", str(before))
            print(json.dumps({"captured": str(before), "bytes": before.stat().st_size}))
        elif action == "show-and-capture":
            marks = json.loads(marks_json or "")
            if not _valid_marks(marks) or not (run_dir / "before.png").is_file():
                raise ValueError("Need valid arrow+text and a baseline screenshot")
            _shotguide("show", "--json", json.dumps(marks, ensure_ascii=False))
            time.sleep(0.15)  # Let Qt paint before the immediate screenshot.
            after = run_dir / "overlay.png"
            _shotguide("capture", str(after))
            status = json.loads(_shotguide("status").stdout)
            arrow = next(item for item in marks if item["type"] == "arrow")
            text_mark = next(item for item in marks if item["type"] == "text")
            arrow_visible = _pixel_visible(run_dir / "before.png", after, arrow)
            text_visible = _text_visible(run_dir / "before.png", after, text_mark)
            visible = arrow_visible and text_visible
            evidence = {
                "count": status.get("count", 0),
                "visual_confirmed": visible,
                "arrow_visible": arrow_visible,
                "text_visible": text_visible,
                "overlay": str(after),
                "before": str(run_dir / "before.png"),
                "arrow": {key: arrow[key] for key in ("x", "y", "x2", "y2")},
                "has_text": True,
            }
            (run_dir / "evidence.json").write_text(
                json.dumps(evidence), encoding="utf-8"
            )
            if (
                os.environ.get(SESSION_ENV) == "1"
                and visible
                and evidence["count"] >= 2
            ):
                state_path = run_dir / "state.json"
                if state_path.is_file():
                    state = json.loads(state_path.read_text(encoding="utf-8"))
                else:
                    state = {"steps": 0, "transitions": 0}
                # A redraw/reposition of one arrow is not a new screen.
                # Only a confirmed wait-change transition advances a step.
                if state["steps"] <= state["transitions"]:
                    if state["steps"] >= 15:
                        raise ValueError("Guidance session exceeded 15 screen steps")
                    state["steps"] += 1
                state["render_count"] = state.get("render_count", 0) + 1
                state_path.write_text(json.dumps(state), encoding="utf-8")
                (run_dir / "marks.json").write_text(
                    json.dumps(marks, ensure_ascii=False), encoding="utf-8"
                )
            print(json.dumps(evidence))
            return 0 if evidence["count"] >= 2 and visible else 2
        elif action == "wait-change" and os.environ.get(SESSION_ENV) == "1":
            seconds = int(marks_json or "0")
            if not 1 <= seconds <= 60:
                raise ValueError("Invalid wait duration")
            print(json.dumps(wait_for_user_change(run_dir, seconds)))
        elif action == "finish" and os.environ.get(SESSION_ENV) == "1":
            state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            evidence = json.loads(
                (run_dir / "evidence.json").read_text(encoding="utf-8")
            )
            if (
                state["steps"] < 1
                or state["transitions"] < 1
                or not evidence["visual_confirmed"]
            ):
                raise ValueError(
                    "Cannot finish without a verified arrow and user transition"
                )
            _shotguide("clear")
            (run_dir / "finished.json").write_text(
                json.dumps({"agent_confirmed": True, **state}), encoding="utf-8"
            )
            print(json.dumps({"finished": True, **state}))
        else:
            raise ValueError("Unknown guidance action")
    except (
        OSError,
        ValueError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ) as exc:
        print(f"guidance error: {exc}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        return 2
    if sys.argv[1] == "hook":
        try:
            msg = json.load(sys.stdin)
            directory = _run_dir()
            answer = policy(msg, directory)
            with (directory / "hook-events.jsonl").open("a", encoding="utf-8") as log:
                log.write(
                    json.dumps(
                        {
                            "tool": (msg.get("toolCall") or {}).get("name"),
                            "decision": answer["decision"],
                        }
                    )
                    + "\n"
                )
        except (OSError, ValueError, TypeError, AttributeError, json.JSONDecodeError):
            answer = {"decision": "deny", "reason": "Guidance hook failure"}
        print(json.dumps(answer))
        return 0
    if sys.argv[1] in {
        "status",
        "capture",
        "show-and-capture",
        "wait-change",
        "finish",
    }:
        return guide_cli(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else None)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
