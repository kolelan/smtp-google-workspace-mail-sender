import smtplib
from email.mime.text import MIMEText

# Параметры (подставьте свои)
smtp_host = 'smtp.gmail.com'
smtp_port = 587
login = 'mail@oleglogvinov.ru'  # ПОЛНЫЙ email
password = '.....'  # Пароль приложения (без пробелов: xxxxxxx...)
from_email = 'mail@oleglogvinov.ru'
to_email = 'mail@yandex.ru'

# Создание сообщения
msg = MIMEText('Тело письма. Привет, это тест!')
msg['Subject'] = 'Тестовый заголовок'
msg['From'] = from_email
msg['To'] = to_email

# Отправка
try:
    server = smtplib.SMTP(smtp_host, smtp_port)
    server.starttls()  # Включаем шифрование
    server.login(login, password)
    server.send_message(msg)
    server.quit()
    print("Письмо успешно отправлено!")
except Exception as e:
    print(f"Ошибка отправки: {e}")