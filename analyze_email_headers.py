#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Скрипт для анализа заголовков email письма и проверки SPF/DKIM аутентификации

Аргументы командной строки:
    file              Путь к файлу с заголовками письма (опционально, можно ввести через stdin)
    --stdin           Читать заголовки из stdin (по умолчанию)

Примеры использования:
    # Анализ заголовков из файла
    python analyze_email_headers.py headers.txt

    # Анализ заголовков из stdin (вставить заголовки и нажать Ctrl+D или Ctrl+Z)
    python analyze_email_headers.py --stdin

    # Или просто вставить заголовки в файл и передать его
    python analyze_email_headers.py < headers.txt
"""

import sys
import re
import argparse
import locale
import os
from typing import Dict, Optional, List

# Настройка кодировки для Windows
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


def parse_headers(header_text: str) -> Dict[str, List[str]]:
    """
    Парсит заголовки письма в словарь
    
    Args:
        header_text: Текст с заголовками письма
    
    Returns:
        Словарь с заголовками (ключ - название заголовка, значение - список значений)
    """
    headers = {}
    current_header = None
    current_value = []
    
    for line in header_text.split('\n'):
        # Продолжение многострочного заголовка
        if line.startswith(('\t', ' ')) and current_header:
            current_value.append(line.strip())
        # Новый заголовок
        elif ':' in line:
            # Сохраняем предыдущий заголовок
            if current_header:
                headers[current_header] = ' '.join(current_value)
            
            # Начинаем новый заголовок
            parts = line.split(':', 1)
            current_header = parts[0].strip()
            current_value = [parts[1].strip()] if len(parts) > 1 else ['']
        else:
            # Пустая строка или не заголовок
            if current_header:
                headers[current_header] = ' '.join(current_value)
                current_header = None
                current_value = []
    
    # Сохраняем последний заголовок
    if current_header:
        headers[current_header] = ' '.join(current_value)
    
    return headers


def analyze_spf(headers: Dict[str, str]) -> Dict[str, any]:
    """
    Анализирует SPF проверку из заголовков
    
    Args:
        headers: Словарь с заголовками
    
    Returns:
        Словарь с результатами анализа SPF
    """
    result = {
        'status': 'unknown',
        'message': '',
        'domain': None,
        'ip': None,
        'raw': None
    }
    
    # Ищем Authentication-Results
    auth_results = None
    for key, value in headers.items():
        if key.lower() == 'authentication-results':
            auth_results = value
            break
    
    if not auth_results:
        result['status'] = 'not_found'
        result['message'] = 'SPF проверка не найдена в заголовках'
        return result
    
    result['raw'] = auth_results
    
    # Ищем spf= в Authentication-Results
    spf_match = re.search(r'spf=(\w+)', auth_results, re.IGNORECASE)
    if spf_match:
        spf_status = spf_match.group(1).lower()
        result['status'] = spf_status
        
        if spf_status == 'pass':
            result['message'] = 'SPF проверка пройдена успешно'
        elif spf_status == 'fail':
            result['message'] = 'SPF проверка не пройдена (письмо отклонено)'
        elif spf_status == 'softfail':
            result['message'] = 'SPF проверка не пройдена (мягкий отказ)'
        elif spf_status == 'neutral':
            result['message'] = 'SPF проверка нейтральна'
        else:
            result['message'] = f'SPF проверка: {spf_status}'
        
        # Извлекаем домен и IP
        domain_match = re.search(r'domain of ([^\s]+)', auth_results)
        if domain_match:
            result['domain'] = domain_match.group(1)
        
        ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[0-9a-f:]+)', auth_results)
        if ip_match:
            result['ip'] = ip_match.group(1)
    
    # Ищем Received-SPF (альтернативный заголовок)
    received_spf = None
    for key, value in headers.items():
        if key.lower() == 'received-spf':
            received_spf = value
            break
    
    if received_spf and result['status'] == 'unknown':
        spf_match = re.search(r'(\w+)\s+\(', received_spf, re.IGNORECASE)
        if spf_match:
            result['status'] = spf_match.group(1).lower()
            result['raw'] = received_spf
    
    return result


def analyze_dkim(headers: Dict[str, str]) -> Dict[str, any]:
    """
    Анализирует DKIM проверку из заголовков
    
    Args:
        headers: Словарь с заголовками
    
    Returns:
        Словарь с результатами анализа DKIM
    """
    result = {
        'status': 'unknown',
        'message': '',
        'domain': None,
        'selector': None,
        'signature': None,
        'raw': None
    }
    
    # Ищем Authentication-Results для DKIM
    auth_results = None
    for key, value in headers.items():
        if key.lower() == 'authentication-results':
            auth_results = value
            break
    
    if auth_results:
        # Ищем dkim= в Authentication-Results
        dkim_match = re.search(r'dkim=(\w+)', auth_results, re.IGNORECASE)
        if dkim_match:
            dkim_status = dkim_match.group(1).lower()
            result['status'] = dkim_status
            
            if dkim_status == 'pass':
                result['message'] = 'DKIM проверка пройдена успешно'
            elif dkim_status == 'fail':
                result['message'] = 'DKIM проверка не пройдена'
            else:
                result['message'] = f'DKIM проверка: {dkim_status}'
            
            # Извлекаем домен из header.i
            header_i_match = re.search(r'header\.i=@?([^\s]+)', auth_results)
            if header_i_match:
                result['domain'] = header_i_match.group(1)
    
    # Ищем DKIM-Signature
    dkim_sig = None
    for key, value in headers.items():
        if key.lower() == 'dkim-signature':
            dkim_sig = value
            break
    
    if dkim_sig:
        result['signature'] = dkim_sig
        result['raw'] = dkim_sig
        
        # Извлекаем домен и селектор из DKIM-Signature
        domain_match = re.search(r'd=([^;]+)', dkim_sig)
        if domain_match:
            result['domain'] = domain_match.group(1).strip()
        
        selector_match = re.search(r's=([^;]+)', dkim_sig)
        if selector_match:
            result['selector'] = selector_match.group(1).strip()
    
    return result


def print_analysis(headers: Dict[str, str]):
    """
    Выводит анализ заголовков письма
    
    Args:
        headers: Словарь с заголовками
    """
    print("=" * 70)
    print("АНАЛИЗ ЗАГОЛОВКОВ EMAIL ПИСЬМА")
    print("=" * 70)
    print()
    
    # Основная информация
    from_addr = headers.get('From', 'Не указан')
    to_addr = headers.get('To', 'Не указан')
    subject = headers.get('Subject', 'Не указан')
    
    print("Основная информация:")
    print(f"  От: {from_addr}")
    print(f"  Кому: {to_addr}")
    print(f"  Тема: {subject}")
    print()
    
    # Анализ SPF
    print("=" * 70)
    print("SPF ПРОВЕРКА")
    print("=" * 70)
    spf_result = analyze_spf(headers)
    
    if spf_result['status'] == 'pass':
        print(f"[OK] {spf_result['message']}")
    elif spf_result['status'] == 'fail':
        print(f"[FAIL] {spf_result['message']}")
    elif spf_result['status'] == 'softfail':
        print(f"[WARNING] {spf_result['message']}")
    elif spf_result['status'] == 'not_found':
        print(f"[?] {spf_result['message']}")
    else:
        print(f"[?] {spf_result['message']}")
    
    if spf_result['domain']:
        print(f"  Домен: {spf_result['domain']}")
    if spf_result['ip']:
        print(f"  IP адрес: {spf_result['ip']}")
    if spf_result['raw']:
        print(f"  Полная информация: {spf_result['raw']}")
    print()
    
    # Анализ DKIM
    print("=" * 70)
    print("DKIM ПРОВЕРКА")
    print("=" * 70)
    dkim_result = analyze_dkim(headers)
    
    if dkim_result['status'] == 'pass':
        print(f"[OK] {dkim_result['message']}")
    elif dkim_result['status'] == 'fail':
        print(f"[FAIL] {dkim_result['message']}")
    elif dkim_result['status'] == 'unknown':
        if dkim_result['signature']:
            print("[?] DKIM подпись найдена, но статус проверки не определен")
        else:
            print("[?] DKIM подпись не найдена в заголовках")
    else:
        print(f"[?] {dkim_result['message']}")
    
    if dkim_result['domain']:
        print(f"  Домен: {dkim_result['domain']}")
    if dkim_result['selector']:
        print(f"  Селектор: {dkim_result['selector']}")
    if dkim_result['signature']:
        # Показываем только основные параметры подписи
        sig_parts = dkim_result['signature'].split(';')
        print("  Параметры подписи:")
        for part in sig_parts[:5]:  # Первые 5 параметров
            part = part.strip()
            if part:
                print(f"    {part}")
        if len(sig_parts) > 5:
            print(f"    ... и еще {len(sig_parts) - 5} параметров")
    print()
    
    # Общий вывод
    print("=" * 70)
    print("ОБЩИЙ РЕЗУЛЬТАТ")
    print("=" * 70)
    
    spf_ok = spf_result['status'] == 'pass'
    dkim_ok = dkim_result['status'] == 'pass'
    
    if spf_ok and dkim_ok:
        print("[OK] Письмо успешно аутентифицировано (SPF и DKIM пройдены)")
    elif spf_ok:
        print("[WARNING] SPF пройден, но DKIM проверка не найдена или не пройдена")
    elif dkim_ok:
        print("[WARNING] DKIM пройден, но SPF проверка не найдена или не пройдена")
    else:
        print("[FAIL] Проблемы с аутентификацией письма")
    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Анализ заголовков email письма и проверка SPF/DKIM аутентификации"
    )
    parser.add_argument(
        "file",
        nargs="?",
        type=argparse.FileType('r', encoding='utf-8'),
        default=sys.stdin,
        help="Файл с заголовками письма (если не указан, читается из stdin)"
    )
    args = parser.parse_args()
    
    try:
        # Читаем заголовки
        header_text = args.file.read()
        
        if not header_text.strip():
            print("[ERROR] Заголовки письма не найдены")
            sys.exit(1)
        
        # Парсим и анализируем
        headers = parse_headers(header_text)
        print_analysis(headers)
        
    except KeyboardInterrupt:
        print("\n\nОперация отменена")
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] Ошибка при анализе: {e}")
        sys.exit(1)
