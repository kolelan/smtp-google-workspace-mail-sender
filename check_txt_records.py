#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Скрипт для проверки TXT-записей DNS через nslookup
"""

import subprocess
import sys
import argparse
import locale
import os

# Домен по умолчанию
DEFAULT_DOMAIN = "oleglogvinov.ru"


def get_console_encoding():
    """
    Определяет кодировку консоли для Windows
    """
    if sys.platform == "win32":
        # В Windows PowerShell обычно используется UTF-8 или системная кодировка
        try:
            # Пробуем получить кодировку консоли
            encoding = sys.stdout.encoding or locale.getpreferredencoding()
            # Если это cp1251 или cp866, используем их, иначе пробуем utf-8
            if encoding and encoding.lower() in ['cp1251', 'cp866', 'utf-8']:
                return encoding
            return 'utf-8'
        except:
            return 'utf-8'
    return 'utf-8'


def check_txt_records(domain: str) -> bool:
    """
    Выполняет nslookup запрос для получения TXT-записей указанного домена
    
    Args:
        domain: Доменное имя для проверки
    
    Returns:
        True если команда выполнена успешно, False в противном случае
    """
    try:
        # Настраиваем кодировку для вывода
        console_encoding = get_console_encoding()
        
        # Если это Windows, настраиваем кодировку stdout и консоли
        if sys.platform == "win32":
            # Устанавливаем кодировку консоли на UTF-8
            try:
                os.system('chcp 65001 >nul 2>&1')
            except:
                pass
            
            if hasattr(sys.stdout, 'reconfigure'):
                try:
                    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
                    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
                except:
                    pass
        
        print(f"Проверка TXT-записей для домена: {domain}\n")
        
        # Выполняем nslookup команду
        # В Windows nslookup всегда выводит в кодировке cp866 (DOS)
        result = subprocess.run(
            ["nslookup", "-type=txt", domain],
            capture_output=True,
            text=False  # Получаем байты
        )
        
        # Декодируем вывод из cp866 (стандартная кодировка nslookup в Windows)
        # и конвертируем в Unicode для правильного отображения
        output_text = None
        if sys.platform == "win32":
            # nslookup в Windows всегда использует cp866
            try:
                output_text = result.stdout.decode('cp866')
            except (UnicodeDecodeError, LookupError):
                # Если cp866 не работает, пробуем другие
                for enc in ['cp1251', 'utf-8']:
                    try:
                        output_text = result.stdout.decode(enc)
                        break
                    except (UnicodeDecodeError, LookupError):
                        continue
                if output_text is None:
                    output_text = result.stdout.decode('utf-8', errors='replace')
        else:
            # Для Linux/Mac используем UTF-8
            try:
                output_text = result.stdout.decode('utf-8')
            except (UnicodeDecodeError, LookupError):
                output_text = result.stdout.decode('utf-8', errors='replace')
        
        # Выводим результат
        # После декодирования из cp866 у нас уже есть правильный Unicode текст
        # Python автоматически конвертирует его в кодировку консоли при выводе
        if output_text:
            print(output_text, end='')
        
        # Обрабатываем stderr аналогично
        if result.stderr:
            stderr_text = None
            if sys.platform == "win32":
                try:
                    stderr_text = result.stderr.decode('cp866')
                except (UnicodeDecodeError, LookupError):
                    for enc in ['cp1251', 'utf-8']:
                        try:
                            stderr_text = result.stderr.decode(enc)
                            break
                        except (UnicodeDecodeError, LookupError):
                            continue
                    if stderr_text is None:
                        stderr_text = result.stderr.decode('utf-8', errors='replace')
            else:
                try:
                    stderr_text = result.stderr.decode('utf-8')
                except (UnicodeDecodeError, LookupError):
                    stderr_text = result.stderr.decode('utf-8', errors='replace')
            
            if stderr_text:
                print(stderr_text, end='', file=sys.stderr)
        
        return result.returncode == 0
        
    except FileNotFoundError:
        print(f"[ERROR] Команда nslookup не найдена. Убедитесь, что она установлена в системе.")
        return False
    except Exception as e:
        print(f"[ERROR] Произошла ошибка при выполнении команды: {e}")
        return False


if __name__ == "__main__":
    # Парсинг аргументов командной строки
    parser = argparse.ArgumentParser(
        description="Проверка TXT-записей DNS для указанного домена"
    )
    parser.add_argument(
        "domain",
        nargs="?",
        default=DEFAULT_DOMAIN,
        help=f"Доменное имя для проверки (по умолчанию: {DEFAULT_DOMAIN})"
    )
    args = parser.parse_args()
    
    # Получение домена
    domain = args.domain.strip() if args.domain else DEFAULT_DOMAIN
    
    if not domain:
        print("[ERROR] Доменное имя не может быть пустым")
        sys.exit(1)
    
    # Выполнение проверки
    success = check_txt_records(domain)
    sys.exit(0 if success else 1)
