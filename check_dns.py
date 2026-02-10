#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Скрипт для проверки DKIM, SPF, MX и DMARC записей в DNS

Аргументы командной строки:
    domain              Доменное имя для проверки (опционально, по умолчанию: oleglogvinov.ru)
    -s, --selector      Селектор DKIM (опционально, по умолчанию: google)
                        Для Google Workspace обычно используется 'google' или 'default'
    --dkim              Проверить только DKIM запись
    --spf               Проверить только SPF запись
    --mx                Проверить MX записи (для получения входящей почты)
    --dmarc             Проверить DMARC запись
    --generate-dmarc    Сгенерировать рекомендуемую DMARC запись
    --dmarc-email       Email для получения DMARC отчетов (используется с --generate-dmarc)

Примеры использования:
    # Проверка обеих записей (DKIM и SPF) для домена по умолчанию
    python check_dns.py

    # Проверка обеих записей для указанного домена
    python check_dns.py example.com

    # Проверка только DKIM записи
    python check_dns.py example.com --dkim

    # Проверка только SPF записи
    python check_dns.py example.com --spf

    # Проверка MX записей
    python check_dns.py example.com --mx

    # Проверка DMARC записи
    python check_dns.py example.com --dmarc

    # Генерация рекомендуемой DMARC записи
    python check_dns.py example.com --generate-dmarc

    # Генерация DMARC записи с указанием email для отчетов
    python check_dns.py example.com --generate-dmarc --dmarc-email reports@example.com

    # Проверка DKIM с указанием селектора
    python check_dns.py example.com -s google

    # Проверка DKIM с автоматическим поиском селектора (если указанный не найден)
    python check_dns.py example.com -s default

Примечание:
    Скрипт автоматически перебирает популярные селекторы DKIM (default, google, mail, selector1, dkim),
    если запись не найдена с указанным селектором.
"""

import subprocess
import sys
import argparse
import locale
import os

# Домен по умолчанию
DEFAULT_DOMAIN = "oleglogvinov.ru"
# Селектор DKIM по умолчанию
DEFAULT_SELECTOR = "google"
# Популярные селекторы DKIM для автоматического перебора
COMMON_DKIM_SELECTORS = ["default", "google", "mail", "selector1", "dkim"]


def get_console_encoding():
    """
    Определяет кодировку консоли для Windows
    """
    if sys.platform == "win32":
        try:
            encoding = sys.stdout.encoding or locale.getpreferredencoding()
            if encoding and encoding.lower() in ['cp1251', 'cp866', 'utf-8']:
                return encoding
            return 'utf-8'
        except:
            return 'utf-8'
    return 'utf-8'


def check_dkim_record(domain: str, selector: str = DEFAULT_SELECTOR) -> bool:
    """
    Выполняет nslookup запрос для получения DKIM записи указанного домена
    
    DKIM запись обычно находится в поддомене вида: selector._domainkey.domain
    
    Args:
        domain: Доменное имя для проверки
        selector: Селектор DKIM (по умолчанию: default)
    
    Returns:
        True если команда выполнена успешно, False в противном случае
    """
    try:
        # Настраиваем кодировку для вывода
        console_encoding = get_console_encoding()
        
        # Если это Windows, настраиваем кодировку stdout и консоли
        if sys.platform == "win32":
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
        
        # Формируем имя поддомена для DKIM записи
        dkim_subdomain = f"{selector}._domainkey.{domain}"
        
        print(f"Проверка DKIM записи для домена: {domain}")
        print(f"Селектор: {selector}")
        print(f"DKIM поддомен: {dkim_subdomain}\n")
        
        # Выполняем nslookup команду для TXT записи
        result = subprocess.run(
            ["nslookup", "-type=txt", dkim_subdomain],
            capture_output=True,
            text=False  # Получаем байты
        )
        
        # Декодируем вывод из cp866 (стандартная кодировка nslookup в Windows)
        output_text = None
        if sys.platform == "win32":
            try:
                output_text = result.stdout.decode('cp866')
            except (UnicodeDecodeError, LookupError):
                for enc in ['cp1251', 'utf-8']:
                    try:
                        output_text = result.stdout.decode(enc)
                        break
                    except (UnicodeDecodeError, LookupError):
                        continue
                if output_text is None:
                    output_text = result.stdout.decode('utf-8', errors='replace')
        else:
            try:
                output_text = result.stdout.decode('utf-8')
            except (UnicodeDecodeError, LookupError):
                output_text = result.stdout.decode('utf-8', errors='replace')
        
        # Выводим результат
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
        
        # Проверяем наличие DKIM записи в выводе
        if result.returncode == 0 and output_text:
            # DKIM запись содержит следующие ключи:
            # v=DKIM1 - версия DKIM протокола (обязательный параметр)
            # k=rsa - алгоритм криптографического ключа (rsa, ed25519 и др.)
            # p=... - публичный ключ в base64 формате (обязательный параметр)
            # h=... - список алгоритмов хеширования (sha1, sha256)
            # s=... - флаги сервисов (email, *)
            # t=... - флаги тестирования (y - тестовый режим, s - строгий режим)
            # Ищем признаки DKIM записи (обычно содержит "v=DKIM1" или "k=rsa")
            dkim_indicators = ['v=DKIM1', 'k=rsa', 'p=MIGfMA0GCSqGSIb3']
            found_dkim = any(indicator.lower() in output_text.lower() for indicator in dkim_indicators)
            
            if found_dkim:
                print("\n[OK] DKIM запись найдена и содержит корректные данные")
            else:
                print("\n[WARNING] TXT запись найдена, но не похожа на DKIM запись")
                print("  Проверьте, что запись содержит 'v=DKIM1' и публичный ключ")
        
        return result.returncode == 0
        
    except FileNotFoundError:
        print(f"[ERROR] Команда nslookup не найдена. Убедитесь, что она установлена в системе.")
        return False
    except Exception as e:
        print(f"[ERROR] Произошла ошибка при выполнении команды: {e}")
        return False


def check_dkim_record_auto(domain: str, selector: str = DEFAULT_SELECTOR) -> bool:
    """
    Выполняет проверку DKIM записи с автоматическим перебором популярных селекторов,
    если запись не найдена с указанным селектором
    
    Args:
        domain: Доменное имя для проверки
        selector: Селектор DKIM для первой попытки (по умолчанию: default)
    
    Returns:
        True если DKIM запись найдена, False в противном случае
    """
    # Формируем список селекторов для проверки: сначала указанный, потом популярные
    if selector not in COMMON_DKIM_SELECTORS:
        selectors_to_try = [selector] + COMMON_DKIM_SELECTORS
    else:
        # Указанный селектор в списке популярных - ставим его первым
        selectors_to_try = [selector] + [s for s in COMMON_DKIM_SELECTORS if s != selector]
    
    # Пробуем каждый селектор
    for current_selector in selectors_to_try:
        # Быстрая проверка наличия записи
        result = subprocess.run(
            ["nslookup", "-type=txt", f"{current_selector}._domainkey.{domain}"],
            capture_output=True,
            text=False
        )
        
        # Декодируем вывод
        output_text = None
        if sys.platform == "win32":
            try:
                output_text = result.stdout.decode('cp866')
            except (UnicodeDecodeError, LookupError):
                try:
                    output_text = result.stdout.decode('utf-8')
                except:
                    output_text = result.stdout.decode('utf-8', errors='replace')
        else:
            try:
                output_text = result.stdout.decode('utf-8')
            except:
                output_text = result.stdout.decode('utf-8', errors='replace')
        
        # Проверяем, найдена ли DKIM запись
        if result.returncode == 0 and output_text:
            dkim_indicators = ['v=DKIM1', 'k=rsa']
            found_dkim = any(indicator.lower() in output_text.lower() for indicator in dkim_indicators)
            if found_dkim:
                # Запись найдена - вызываем полную проверку с найденным селектором
                if current_selector != selector:
                    print(f"[INFO] DKIM запись найдена с селектором: {current_selector} (вместо указанного: {selector})")
                return check_dkim_record(domain, current_selector)
    
    # Если ничего не найдено, все равно вызываем проверку с исходным селектором для полного вывода
    return check_dkim_record(domain, selector)


def check_spf_record(domain: str) -> bool:
    """
    Выполняет nslookup запрос для получения SPF записи указанного домена
    
    SPF запись обычно находится в TXT записи самого домена и начинается с "v=spf1"
    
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
        
        print(f"Проверка SPF записи для домена: {domain}\n")
        
        # Выполняем nslookup команду для TXT записи домена
        result = subprocess.run(
            ["nslookup", "-type=txt", domain],
            capture_output=True,
            text=False  # Получаем байты
        )
        
        # Декодируем вывод из cp866 (стандартная кодировка nslookup в Windows)
        output_text = None
        if sys.platform == "win32":
            try:
                output_text = result.stdout.decode('cp866')
            except (UnicodeDecodeError, LookupError):
                for enc in ['cp1251', 'utf-8']:
                    try:
                        output_text = result.stdout.decode(enc)
                        break
                    except (UnicodeDecodeError, LookupError):
                        continue
                if output_text is None:
                    output_text = result.stdout.decode('utf-8', errors='replace')
        else:
            try:
                output_text = result.stdout.decode('utf-8')
            except (UnicodeDecodeError, LookupError):
                output_text = result.stdout.decode('utf-8', errors='replace')
        
        # Выводим результат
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
        
        # Проверяем наличие SPF записи в выводе
        if result.returncode == 0 and output_text:
            # SPF запись содержит следующие ключи и механизмы:
            # v=spf1 - версия SPF протокола (обязательный параметр)
            # include:domain - включает политику другого домена
            # a - разрешает отправку с IP адресов домена (A записи)
            # mx - разрешает отправку с MX серверов домена
            # ip4:address - разрешает конкретный IPv4 адрес или подсеть
            # ip6:address - разрешает конкретный IPv6 адрес или подсеть
            # ~all - мягкий отказ (soft fail) - письма принимаются, но помечаются как подозрительные
            # -all - жесткий отказ (hard fail) - письма отклоняются
            # +all - разрешает все (не рекомендуется из соображений безопасности)
            # ?all - нейтральный (neutral) - не определяет политику
            # Ищем признаки SPF записи (обычно содержит "v=spf1")
            spf_indicators = ['v=spf1']
            found_spf = any(indicator.lower() in output_text.lower() for indicator in spf_indicators)
            
            if found_spf:
                print("\n[OK] SPF запись найдена и содержит корректные данные")
                # Извлекаем и показываем SPF запись
                lines = output_text.split('\n')
                for line in lines:
                    if 'v=spf1' in line.lower():
                        # Находим полную SPF запись
                        spf_line = line.strip()
                        if 'text =' in spf_line.lower():
                            # Извлекаем значение после "text ="
                            parts = spf_line.split('=', 1)
                            if len(parts) > 1:
                                spf_value = parts[1].strip().strip('"')
                                print(f"  SPF запись: {spf_value}")
                        break
            else:
                print("\n[WARNING] TXT запись найдена, но SPF запись не обнаружена")
                print("  SPF запись должна начинаться с 'v=spf1'")
        
        return result.returncode == 0
        
    except FileNotFoundError:
        print(f"[ERROR] Команда nslookup не найдена. Убедитесь, что она установлена в системе.")
        return False
    except Exception as e:
        print(f"[ERROR] Произошла ошибка при выполнении команды: {e}")
        return False


def check_mx_records(domain: str) -> bool:
    """
    Выполняет nslookup запрос для получения MX записей указанного домена
    
    MX записи используются для получения входящей почты (не для отправки!)
    SMTP серверы для отправки могут отличаться от MX записей
    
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
        
        print(f"Проверка MX записей для домена: {domain}")
        print("(MX записи используются для получения входящей почты, не для отправки)\n")
        
        # Выполняем nslookup команду для MX записи
        result = subprocess.run(
            ["nslookup", "-type=mx", domain],
            capture_output=True,
            text=False  # Получаем байты
        )
        
        # Декодируем вывод из cp866 (стандартная кодировка nslookup в Windows)
        output_text = None
        if sys.platform == "win32":
            try:
                output_text = result.stdout.decode('cp866')
            except (UnicodeDecodeError, LookupError):
                for enc in ['cp1251', 'utf-8']:
                    try:
                        output_text = result.stdout.decode(enc)
                        break
                    except (UnicodeDecodeError, LookupError):
                        continue
                if output_text is None:
                    output_text = result.stdout.decode('utf-8', errors='replace')
        else:
            try:
                output_text = result.stdout.decode('utf-8')
            except (UnicodeDecodeError, LookupError):
                output_text = result.stdout.decode('utf-8', errors='replace')
        
        # Выводим результат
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
        
        # Проверяем наличие MX записей
        if result.returncode == 0 and output_text:
            # Ищем MX записи в выводе
            if 'mail exchanger' in output_text.lower() or 'mx preference' in output_text.lower():
                print("\n[OK] MX записи найдены")
                print("\nВажно:")
                print("  - MX записи используются для ПОЛУЧЕНИЯ входящей почты")
                print("  - Для ОТПРАВКИ почты используются SMTP серверы (smtp.gmail.com, smtp.google.com)")
                print("  - smtp.gmail.com и smtp.google.com - оба валидны для отправки через Google Workspace")
            else:
                print("\n[WARNING] MX записи не найдены")
        
        return result.returncode == 0
        
    except FileNotFoundError:
        print(f"[ERROR] Команда nslookup не найдена. Убедитесь, что она установлена в системе.")
        return False
    except Exception as e:
        print(f"[ERROR] Произошла ошибка при выполнении команды: {e}")
        return False


def check_dmarc_record(domain: str) -> bool:
    """
    Выполняет nslookup запрос для получения DMARC записи указанного домена
    
    DMARC запись обычно находится в поддомене: _dmarc.domain
    DMARC использует SPF и DKIM для защиты от подделки email
    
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
        
        # Формируем имя поддомена для DMARC записи
        dmarc_subdomain = f"_dmarc.{domain}"
        
        print(f"Проверка DMARC записи для домена: {domain}")
        print(f"DMARC поддомен: {dmarc_subdomain}\n")
        
        # Выполняем nslookup команду для TXT записи
        result = subprocess.run(
            ["nslookup", "-type=txt", dmarc_subdomain],
            capture_output=True,
            text=False  # Получаем байты
        )
        
        # Декодируем вывод из cp866 (стандартная кодировка nslookup в Windows)
        output_text = None
        if sys.platform == "win32":
            try:
                output_text = result.stdout.decode('cp866')
            except (UnicodeDecodeError, LookupError):
                for enc in ['cp1251', 'utf-8']:
                    try:
                        output_text = result.stdout.decode(enc)
                        break
                    except (UnicodeDecodeError, LookupError):
                        continue
                if output_text is None:
                    output_text = result.stdout.decode('utf-8', errors='replace')
        else:
            try:
                output_text = result.stdout.decode('utf-8')
            except (UnicodeDecodeError, LookupError):
                output_text = result.stdout.decode('utf-8', errors='replace')
        
        # Выводим результат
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
        
        # Проверяем наличие DMARC записи в выводе
        if result.returncode == 0 and output_text:
            # DMARC запись содержит следующие ключи:
            # v=DMARC1 - версия DMARC протокола (обязательный параметр)
            # p=none/quarantine/reject - политика обработки (обязательный параметр)
            #   none - только мониторинг, письма принимаются
            #   quarantine - письма помечаются как подозрительные
            #   reject - письма отклоняются
            # rua=mailto:... - email для агрегированных отчетов (опционально)
            # ruf=mailto:... - email для детальных отчетов о неудачах (опционально)
            # pct=100 - процент писем для применения политики (опционально, по умолчанию 100)
            # sp=none/quarantine/reject - политика для поддоменов (опционально)
            # adkim=r/s - строгость проверки DKIM: r=relaxed (по умолчанию), s=strict (опционально)
            # aspf=r/s - строгость проверки SPF: r=relaxed (по умолчанию), s=strict (опционально)
            # fo=0/1/d/s - формат отчетов о неудачах (опционально)
            # rf=afrf/iodef - формат отчетов (опционально)
            # ri=86400 - интервал отправки отчетов в секундах (опционально, по умолчанию 86400)
            # Ищем признаки DMARC записи
            dmarc_indicators = ['v=DMARC1']
            found_dmarc = any(indicator.lower() in output_text.lower() for indicator in dmarc_indicators)
            
            if found_dmarc:
                print("\n[OK] DMARC запись найдена")
                # Извлекаем и показываем DMARC запись
                lines = output_text.split('\n')
                for line in lines:
                    if 'v=DMARC1' in line or 'text =' in line.lower():
                        # Находим полную DMARC запись
                        dmarc_line = line.strip()
                        if 'text =' in dmarc_line.lower():
                            # Извлекаем значение после "text ="
                            parts = dmarc_line.split('=', 1)
                            if len(parts) > 1:
                                dmarc_value = parts[1].strip().strip('"')
                                print(f"  DMARC запись: {dmarc_value}")
                        elif 'v=DMARC1' in dmarc_line:
                            print(f"  DMARC запись: {dmarc_line}")
                        break
            else:
                print("\n[WARNING] TXT запись найдена, но не похожа на DMARC запись")
                print("  Проверьте, что запись содержит 'v=DMARC1'")
        
        return result.returncode == 0
        
    except FileNotFoundError:
        print(f"[ERROR] Команда nslookup не найдена. Убедитесь, что она установлена в системе.")
        return False
    except Exception as e:
        print(f"[ERROR] Произошла ошибка при выполнении команды: {e}")
        return False


def generate_dmarc_recommendation(domain: str, report_email: str = None) -> str:
    """
    Генерирует рекомендуемую DMARC запись на основе текущих настроек
    
    Args:
        domain: Доменное имя
        report_email: Email для получения отчетов (опционально)
    
    Returns:
        Рекомендуемая DMARC запись в виде строки
    """
    # Базовая DMARC запись для начала (мониторинг)
    # Рекомендуется начать с p=none для мониторинга, затем перейти на p=quarantine, и только потом на p=reject
    
    dmarc_parts = ["v=DMARC1"]
    
    # Политика: начинаем с none для мониторинга
    dmarc_parts.append("p=none")
    
    # Email для агрегированных отчетов
    if report_email:
        dmarc_parts.append(f"rua=mailto:{report_email}")
    else:
        # Используем домен по умолчанию
        dmarc_parts.append(f"rua=mailto:dmarc@{domain}")
    
    # Процент писем для применения политики (100% по умолчанию)
    dmarc_parts.append("pct=100")
    
    # Строгость проверки (relaxed по умолчанию, можно оставить или указать strict)
    # Для начала используем relaxed
    # dmarc_parts.append("adkim=r")  # relaxed для DKIM (по умолчанию)
    # dmarc_parts.append("aspf=r")   # relaxed для SPF (по умолчанию)
    
    return "; ".join(dmarc_parts)


if __name__ == "__main__":
    # Парсинг аргументов командной строки
    parser = argparse.ArgumentParser(
        description="Проверка DKIM и SPF записей в DNS для указанного домена"
    )
    parser.add_argument(
        "domain",
        nargs="?",
        default=DEFAULT_DOMAIN,
        help=f"Доменное имя для проверки (по умолчанию: {DEFAULT_DOMAIN})"
    )
    parser.add_argument(
        "-s", "--selector",
        default=DEFAULT_SELECTOR,
        help=f"Селектор DKIM (по умолчанию: {DEFAULT_SELECTOR}). "
             f"Для Google Workspace обычно используется 'google' или 'default'"
    )
    parser.add_argument(
        "--dkim",
        action="store_true",
        help="Проверить только DKIM запись"
    )
    parser.add_argument(
        "--spf",
        action="store_true",
        help="Проверить только SPF запись"
    )
    parser.add_argument(
        "--mx",
        action="store_true",
        help="Проверить MX записи (для получения входящей почты)"
    )
    parser.add_argument(
        "--dmarc",
        action="store_true",
        help="Проверить DMARC запись"
    )
    parser.add_argument(
        "--generate-dmarc",
        action="store_true",
        help="Сгенерировать рекомендуемую DMARC запись"
    )
    parser.add_argument(
        "--dmarc-email",
        type=str,
        help="Email для получения DMARC отчетов (используется с --generate-dmarc)"
    )
    args = parser.parse_args()
    
    # Получение домена и селектора
    domain = args.domain.strip() if args.domain else DEFAULT_DOMAIN
    selector = args.selector.strip() if args.selector else DEFAULT_SELECTOR
    
    if not domain:
        print("[ERROR] Доменное имя не может быть пустым")
        sys.exit(1)
    
    if not selector:
        print("[ERROR] Селектор DKIM не может быть пустым")
        sys.exit(1)
    
    # Генерация DMARC записи
    if args.generate_dmarc:
        print("=" * 70)
        print("РЕКОМЕНДУЕМАЯ DMARC ЗАПИСЬ")
        print("=" * 70)
        print()
        
        report_email = args.dmarc_email or f"dmarc@{domain}"
        dmarc_record = generate_dmarc_recommendation(domain, report_email)
        
        print(f"Домен: {domain}")
        print(f"Поддомен для записи: _dmarc.{domain}")
        print(f"Тип записи: TXT")
        print()
        print("Рекомендуемая DMARC запись:")
        print(f"  {dmarc_record}")
        print()
        print("Инструкция по настройке:")
        print(f"  1. Создайте TXT запись для поддомена: _dmarc.{domain}")
        print(f"  2. Установите значение: {dmarc_record}")
        print()
        print("Рекомендации:")
        print("  - Начните с p=none для мониторинга (1-2 недели)")
        print("  - Затем перейдите на p=quarantine (1-2 недели)")
        print("  - И только потом на p=reject для максимальной защиты")
        print()
        print("Параметры:")
        print("  p=none - только мониторинг, письма принимаются")
        print("  p=quarantine - письма помечаются как подозрительные")
        print("  p=reject - письма отклоняются")
        print(f"  rua=mailto:{report_email} - email для получения агрегированных отчетов")
        print()
        sys.exit(0)
    
    # Определяем, что проверять
    check_dkim = args.dkim or (not args.spf and not args.mx and not args.dmarc)  # Проверяем DKIM если указан флаг или если не указаны другие
    check_spf = args.spf or (not args.dkim and not args.mx and not args.dmarc)  # Проверяем SPF если указан флаг или если не указаны другие
    check_mx = args.mx  # Проверяем MX только если явно указан флаг
    check_dmarc = args.dmarc  # Проверяем DMARC только если явно указан флаг
    
    # Выполнение проверок
    success = True
    
    if check_dkim:
        print("=" * 60)
        dkim_success = check_dkim_record_auto(domain, selector)
        success = success and dkim_success
        print()
    
    if check_spf:
        print("=" * 60)
        spf_success = check_spf_record(domain)
        success = success and spf_success
        print()
    
    if check_mx:
        print("=" * 60)
        mx_success = check_mx_records(domain)
        success = success and mx_success
        print()
    
    if check_dmarc:
        print("=" * 60)
        dmarc_success = check_dmarc_record(domain)
        success = success and dmarc_success
        print()
    
    sys.exit(0 if success else 1)
