#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SMTP Google Workspace Mail Sender
Отправка писем через SMTP сервер Google с использованием TLS шифрования
"""

import smtplib
import socket
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional
import sys
import argparse


# Конфигурация SMTP сервера
SMTP_HOST = "smtp.gmail.com"  # Для обычной отправки с аутентификацией используйте "smtp.gmail.com"
SMTP_PORT = 587 #587 для TLS, 465 для SSL
SMTP_TIMEOUT = 30  # Таймаут соединения в секундах

# Альтернативные SMTP адреса Google для автоматического перебора
GOOGLE_SMTP_HOSTS = [
    "smtp.gmail.com",           # Основной адрес
    "smtp.google.com",          # Альтернативный адрес
    "smtp-relay.gmail.com",    # SMTP релей (может требовать специальной настройки)
]
LOGIN = "mail@oleglogvinov.ru"
PASSWORD = "......."

# Параметры письма
MAIL_FROM = "mail@oleglogvinov.ru"
MAIL_TITLE = "Заголовок письма"
MAIL_BODY = "Тело письма"


def check_internet_connection(timeout: int = 5) -> bool:
    """
    Проверяет наличие интернет-соединения
    
    Args:
        timeout: Таймаут для проверки в секундах
    
    Returns:
        True если интернет-соединение доступно, False в противном случае
    """
    # Проверяем подключение к известным DNS серверам
    test_hosts = [
        ("8.8.8.8", 53),  # Google DNS
        ("1.1.1.1", 53),  # Cloudflare DNS
        ("google.com", 80),  # Google
    ]
    
    for host, port in test_hosts:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                print(f"[OK] Интернет-соединение доступно (проверено через {host}:{port})")
                return True
        except Exception:
            continue
    
    print("[ERROR] Интернет-соединение недоступно")
    return False


def check_port_accessibility(host: str, port: int, timeout: int = 5) -> bool:
    """
    Проверяет доступность порта на указанном хосте (исключает проблемы с файерволом)
    
    Args:
        host: Адрес хоста
        port: Номер порта
        timeout: Таймаут для проверки в секундах
    
    Returns:
        True если порт доступен, False в противном случае
    """
    try:
        print(f"Проверка доступности порта {port} на {host}...")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        
        if result == 0:
            print(f"[OK] Порт {port} доступен на {host}")
            return True
        else:
            print(f"[ERROR] Порт {port} недоступен на {host} (код ошибки: {result})")
            print(f"  Возможные причины:")
            print(f"  - Порт заблокирован файрволом или антивирусом")
            print(f"  - Хост недоступен")
            return False
    except socket.gaierror as e:
        print(f"[ERROR] Не удалось разрешить имя хоста {host}: {e}")
        return False
    except socket.timeout:
        print(f"[ERROR] Таймаут при проверке порта {port} на {host}")
        print(f"  Возможные причины:")
        print(f"  - Порт заблокирован файрволом или антивирусом")
        print(f"  - Хост недоступен")
        return False
    except Exception as e:
        print(f"[ERROR] Ошибка при проверке порта: {e}")
        return False


def _try_send_email(
    message: MIMEMultipart,
    smtp_host: str,
    smtp_port: int,
    smtp_timeout: int,
    login: str,
    password: str,
    mail_from: str,
    to_email: str
) -> bool:
    """
    Внутренняя функция для попытки отправки письма с указанным паролем
    
    Returns:
        True если успешно
    
    Raises:
        Различные исключения при ошибках подключения/отправки
    """
    # Подключение к SMTP серверу и отправка письма
    print(f"Попытка подключения к {smtp_host}:{smtp_port}...")
    
    # Используем SSL для порта 465, TLS для порта 587
    if smtp_port == 465:
        # SSL соединение для порта 465
        print("Использование SSL шифрования (порт 465)...")
        with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=smtp_timeout) as server:
            # Авторизация
            print("Выполнение аутентификации...")
            server.login(login, password)
            
            # Отправка письма
            print(f"Отправка письма на {to_email}...")
            text = message.as_string()
            server.sendmail(mail_from, to_email, text)
    else:
        # TLS соединение для порта 587
        with smtplib.SMTP(smtp_host, smtp_port, timeout=smtp_timeout) as server:
            # Включение TLS шифрования
            print("Включение TLS шифрования...")
            server.starttls()
            
            # Авторизация
            print("Выполнение аутентификации...")
            server.login(login, password)
            
            # Отправка письма
            print(f"Отправка письма на {to_email}...")
            text = message.as_string()
            server.sendmail(mail_from, to_email, text)
    
    print(f"[OK] Письмо успешно отправлено на {to_email}")
    return True


def send_email(
    to_email: str,
    smtp_host: str = SMTP_HOST,
    smtp_port: int = SMTP_PORT,
    smtp_timeout: int = SMTP_TIMEOUT,
    login: str = LOGIN,
    password: str = PASSWORD,
    mail_from: str = MAIL_FROM,
    mail_title: str = MAIL_TITLE,
    mail_body: str = MAIL_BODY
) -> bool:
    """
    Отправляет письмо через SMTP сервер Google с использованием TLS
    
    Args:
        to_email: Email адрес получателя
        smtp_host: Адрес SMTP сервера
        smtp_port: Порт SMTP сервера
        login: Логин для авторизации
        password: Пароль для авторизации
        mail_from: Email отправителя
        mail_title: Заголовок письма
        mail_body: Тело письма
    
    Returns:
        True если письмо отправлено успешно, False в противном случае
    """
    # Предварительные проверки
    print("\n=== Проверка соединения ===")
    if not check_internet_connection():
        print("\n[ERROR] Невозможно отправить письмо: отсутствует интернет-соединение")
        return False
    
    # Проверка порта с увеличенным таймаутом
    port_accessible = check_port_accessibility(smtp_host, smtp_port, timeout=15)
    if not port_accessible:
        print(f"\n[WARNING] Порт {smtp_port} недоступен при предварительной проверке")
        print("Попытка подключения все равно будет выполнена (проверка может быть неточной)")
    
    print("\n=== Отправка письма ===\n")
    
    # Создание сообщения
    message = MIMEMultipart()
    message["From"] = mail_from
    message["To"] = to_email
    message["Subject"] = mail_title
    
    # Добавление тела письма
    message.attach(MIMEText(mail_body, "plain", "utf-8"))
    
    # Убираем пробелы из пароля для первой попытки
    password_clean = password.replace(" ", "")
    passwords_to_try = []
    
    if password != password_clean:
        print(f"[INFO] Пробелы удалены из пароля для первой попытки")
        passwords_to_try.append(password_clean)
        passwords_to_try.append(password)  # Попробуем и исходный
    else:
        passwords_to_try.append(password)
    
    # Определяем список SMTP хостов для перебора
    smtp_hosts_to_try = [smtp_host]
    # Если используется стандартный хост, добавляем альтернативы
    if smtp_host == SMTP_HOST or smtp_host in GOOGLE_SMTP_HOSTS:
        for alt_host in GOOGLE_SMTP_HOSTS:
            if alt_host != smtp_host and alt_host not in smtp_hosts_to_try:
                smtp_hosts_to_try.append(alt_host)
    
    # Пробуем отправить с разными SMTP хостами и вариантами пароля
    try:
        last_auth_error = None
        last_connection_error = None
        
        for current_host in smtp_hosts_to_try:
            if current_host != smtp_host:
                print(f"\n[INFO] Пробуем альтернативный SMTP хост: {current_host}")
            
            for pwd in passwords_to_try:
                try:
                    if len(passwords_to_try) > 1 and pwd == password_clean:
                        print(f"[INFO] Попытка с паролем без пробелов...")
                    elif len(passwords_to_try) > 1 and pwd == password:
                        print(f"[INFO] Пароль без пробелов не подошел, пробуем исходный пароль...")
                    return _try_send_email(message, current_host, smtp_port, smtp_timeout, login, pwd, mail_from, to_email)
                except smtplib.SMTPAuthenticationError as e:
                    last_auth_error = e
                    if len(passwords_to_try) > 1 and pwd == password_clean:
                        continue  # Попробуем следующий вариант пароля
                    else:
                        break  # Больше пробовать нечего с этим хостом
                except (socket.timeout, OSError, ConnectionRefusedError, socket.gaierror) as e:
                    last_connection_error = e
                    # Пробуем следующий хост
                    break
        
        # Если все попытки не удались
        if last_auth_error:
            print(f"[ERROR] Ошибка аутентификации: {last_auth_error}")
            print(f"  Проверьте правильность логина и пароля")
            print(f"  Для Google Workspace может потребоваться пароль приложения вместо обычного пароля")
            return False
        elif last_connection_error:
            # Пробрасываем ошибку соединения для обработки ниже
            raise last_connection_error
        
    except socket.timeout as e:
        print(f"[ERROR] Ошибка таймаута соединения: не удалось подключиться к {smtp_host}:{smtp_port} за {smtp_timeout} секунд")
        print(f"  Возможные причины:")
        print(f"  - Неправильный SMTP хост (для Google Workspace с аутентификацией используйте 'smtp.gmail.com')")
        print(f"  - Блокировка порта {smtp_port} файрволом или антивирусом")
        print(f"  - Проблемы с интернет-соединением")
        print(f"  - SMTP сервер недоступен")
        return False
    except socket.gaierror as e:
        print(f"[ERROR] Ошибка разрешения имени хоста: не удалось найти адрес {smtp_host}")
        print(f"  Проверьте правильность SMTP хоста")
        return False
    except ConnectionRefusedError as e:
        print(f"[ERROR] Соединение отклонено: сервер {smtp_host}:{smtp_port} отклонил подключение")
        print(f"  Возможные причины:")
        print(f"  - Неправильный порт")
        print(f"  - Сервер не принимает соединения")
        return False
    except OSError as e:
        if "10060" in str(e) or "timed out" in str(e).lower():
            print(f"[ERROR] Ошибка таймаута соединения (WinError 10060): не удалось подключиться к {smtp_host}:{smtp_port}")
            print(f"  Возможные причины:")
            print(f"  - Неправильный SMTP хост (для Google Workspace с аутентификацией используйте 'smtp.gmail.com')")
            print(f"  - Блокировка порта {smtp_port} файрволом или антивирусом")
            print(f"  - Проблемы с интернет-соединением")
            print(f"  - SMTP сервер недоступен")
        else:
            print(f"[ERROR] Ошибка сети: {e}")
        return False
    except smtplib.SMTPAuthenticationError as e:
        print(f"[ERROR] Ошибка аутентификации: {e}")
        print(f"  Проверьте правильность логина и пароля")
        print(f"  Для Google Workspace может потребоваться пароль приложения вместо обычного пароля")
        return False
    except smtplib.SMTPException as e:
        print(f"[ERROR] Ошибка SMTP: {e}")
        return False
    except Exception as e:
        print(f"[ERROR] Произошла неожиданная ошибка: {type(e).__name__}: {e}")
        return False


if __name__ == "__main__":
    # Парсинг аргументов командной строки
    parser = argparse.ArgumentParser(description="Отправка писем через SMTP Google Workspace")
    parser.add_argument("email", nargs="?", help="Email адрес получателя")
    args = parser.parse_args()
    
    # Получение email получателя
    if args.email:
        recipient_email = args.email.strip()
    else:
        try:
            recipient_email = input("Введите email получателя: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nОперация отменена")
            sys.exit(1)
    
    if recipient_email:
        send_email(recipient_email)
    else:
        print("Email получателя не указан")
        sys.exit(1)