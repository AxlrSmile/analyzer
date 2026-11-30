# Публичное демо на Oracle Cloud (бесплатно)

Веб-версия анализатора, Ollama и Semgrep на одной бесплатной виртуальной машине
Oracle Cloud Always Free (Ampere A1: 4 ядра ARM, 24 ГБ RAM). Вход по паролю, HTTPS.

> **Это демо-сервер.** Не загружайте туда настоящий код: он уходит на чужой
> сервер, а идея проекта в том, что код не покидает компьютер. Для реальной
> работы запускайте анализатор локально.

## Схема

```
браузер ──HTTPS + пароль──► Caddy :443 ──► app :8080 (Java, Semgrep) ──► ollama :11434
                            (наружу открыт только Caddy; app и ollama — во внутренней сети Docker)
```

## 1. Аккаунт Oracle Cloud (делаете сами)

1. Зарегистрируйтесь на <https://signup.cloud.oracle.com>. Нужна банковская карта
   для проверки личности; Always Free ничего не списывает.
2. **Home Region** выбирается один раз и навсегда. Берите регион, где есть
   свободные Ampere A1 (часто советуют Frankfurt, Amsterdam, Stockholm).
3. Не переходите на Pay As You Go, если не хотите рисковать списаниями.
   Включите бюджетное оповещение: *Billing → Budgets*, сумма 1 $.

## 2. Виртуальная машина

1. *Compute → Instances → Create instance*.
2. Image: **Ubuntu 22.04** (или 24.04). Shape: **VM.Standard.A1.Flex**, 4 OCPU, 24 GB.
   Если пишет *Out of capacity* — попробуйте другой Availability Domain или позже.
3. Добавьте свой SSH-ключ (или скачайте сгенерированный).
4. *Networking → Virtual Cloud Network → Security List → Add Ingress Rules*:
   источник `0.0.0.0/0`, TCP, порты **80** и **443**.

## 3. Установка (5 команд)

```bash
ssh ubuntu@<публичный-IP>
git clone -b deploy/oracle-cloud https://github.com/AxlrSmile/analyzer.git
cd analyzer/deploy/oracle
chmod +x setup.sh
./setup.sh                 # или ./setup.sh ваш-домен.duckdns.org
```

Скрипт ставит Docker, открывает порты 80/443 во внутреннем файрволе Ubuntu,
придумывает пароль, собирает образ, скачивает модель и запускает всё. В конце
выводит адрес вида `https://152-67-1-2.sslip.io`, логин `demo` и пароль (они же
лежат в `~/analyzer-demo-credentials.txt`). Первый запуск занимает 10–20 минут.

## Обслуживание

| Задача | Команда (в `deploy/oracle`) |
| --- | --- |
| Логи | `sudo docker compose logs -f app` |
| Перезапуск | `sudo docker compose restart` |
| Обновить код | `git pull && sudo docker compose up -d --build` |
| Остановить | `sudo docker compose down` |
| Сменить пароль | удалить `.env`, снова `./setup.sh` |
| Быстрее, но слабее | в `.env` `OLLAMA_MODEL=qwen2.5-coder:3b`, затем `sudo docker compose exec ollama ollama pull qwen2.5-coder:3b && sudo docker compose up -d` |

## Что важно знать

- **Скорость.** GPU нет, модель работает на CPU: 7B-модель отвечает минуты на
  файл. Одновременно идёт только один скан, остальные получают «занято».
- **Защита.** Пароль на всё (Caddy basic auth), HTTPS, лимит 3 МБ на запрос
  (приложение само режет до 5 файлов по 256 КБ и 500 строк). Исправления только
  компилируются `javac -proc:none`, код никогда не запускается. Порты Ollama и
  приложения наружу не открыты.
- **Простой.** Oracle может забрать бесплатную ВМ, если она 7 дней почти не
  нагружена. Если демо нужно только к защите, поднимите его за пару дней до неё.
- `.env` с хешем пароля в репозиторий не коммитится.
