"""Точка запуска учебного защищенного приложения."""

from app.config import load_settings


def build_startup_message(app_name: str, app_env: str) -> str:
    """Сформировать сообщение без раскрытия конфиденциальных данных."""

    return f"{app_name}: приложение запущено в режиме {app_env}"


def main() -> None:
    """Запустить приложение."""

    import sys
    from app.crypto_fields import load_data_key
    try:
        load_data_key()
    except ValueError:
        print("Некорректная конфигурация ключа данных")
        raise SystemExit(2)
    if len(sys.argv) > 1:
        from app.cli import run
        raise SystemExit(run(sys.argv[1:]))
    settings = load_settings()
    message = build_startup_message(
        app_name=settings.app_name,
        app_env=settings.app_env,
    )
    print(message)


if __name__ == "__main__":
    main()
