<p align="center">
  <img src="panel/static/panel/pwa/v1/icon-192.png" width="72" alt="">
</p>
<h1 align="center">KeenPanel</h1>
<p align="center">
  <strong>Управляйте роутерами Keenetic и Netcraze с телефона или компьютера</strong><br>
  Одна панель на вашем VPS для всех роутеров, даже без публичного IP.
</p>
<p align="center">
  <a href="#установка-на-vps">Установка</a> ·
  <a href="#подключение-роутера">Первый роутер</a> ·
  <a href="#обновить-keenpanel">Обновление</a> ·
  <a href="#удалить-keenpanel">Удаление</a> ·
  <a href="docs/GUIDE.md">Руководство</a>
</p>

![Клиенты KeenPanel, версии KeeneticOS и быстрый вход в приложения](docs/screenshots/clients.png)

- **Сеть.** Следите за [трафиком WAN и устройств](docs/TRAFFIC.md) и получайте [уведомления об обрывах](docs/GUIDE.md#уведомления-об-интерфейсах) на выбранных интерфейсах.
- **Обновления.** Проверяйте версии KeeneticOS и [обновляйте роутеры](docs/GUIDE.md#обновление-keeneticos) по одному или все по очереди.
- **Приложения.** Открывайте Keenetic, AWG Manager, HydraRoute и [другие веб-интерфейсы](docs/GUIDE.md#приложения-через-amneziawg) прямо из списка клиентов.
- **[Терминал Entware](docs/GUIDE.md#терминал-ssh-для-entware).** Подключайтесь по SSH к локальному IP роутера через AmneziaWG. Можно сохранить вход, переключаться между вкладками и копировать текст на телефоне.

<p align="center">
  <img src="docs/screenshots/overview.png" width="31%" alt="Обзор сети">
  <img src="docs/screenshots/mobile.png" width="31%" alt="Карточка клиента и приложения">
  <img src="docs/screenshots/terminal.png" width="31%" alt="Терминал Entware с двумя подключениями">
</p>
<p align="center"><sub>Обзор сети · Карточка роутера · Терминал SSH. Данные демонстрационные.</sub></p>

## Установка на VPS

Установщик настроит панель, HTTPS и [отдельный сервер AmneziaWG 2.0](docs/WIREGUARD_TEST.md#если-на-vps-уже-работает-vpn). [Проверены](docs/WIREGUARD_TEST.md#совместимость-систем) Ubuntu 24.04 и 26.04 LTS, Debian 12 и 13 (amd64). Нужен VPS с поддержкой модулей ядра.

1. Направьте [домен и поддомены](docs/WIREGUARD_TEST.md#домен-и-доступ-к-приложениям) на IPv4 сервера. Например, `panel.example.com` и `*.panel.example.com`.
2. Откройте TCP 80 и 443, а также диапазон UDP, который покажет установщик (обычно 51871–51902).
3. Скопируйте блок целиком в терминал VPS и введите домен без `https://`. Почта не требуется.

```bash
sudo apt-get update && sudo apt-get install -y git ca-certificates &&
git clone --depth 1 --branch main https://github.com/Sam4015/KeenPanel.git &&
sudo bash KeenPanel/scripts/install.sh
```

**Первый вход.** Откройте личную ссылку из последнего блока в консоли. Логин — `admin`, временный пароль — `admin`. Сразу задайте новый пароль. [Как повторно вывести ссылку](docs/GUIDE.md#первый-вход)

## Подключение роутера

Нажмите **Добавить объект**, укажите имя и данные входа в роутер. Выберите **Создать и скачать конфиг**. Импортируйте файл в AWG Manager или совместимый интерфейс AmneziaWG 2.0 и включите туннель. Откройте **Клиенты** и нажмите на имя роутера.

По умолчанию панель попробует закрыть внешний HTTP по IPv4. [Как сохранить свои правила или подключиться по HTTPS без туннеля](docs/GUIDE.md#как-добавить-клиента)

## Обновить KeenPanel

Выполните на VPS. Скрипт загрузит версию из `main` и перед изменениями создаст резервную копию. Пароли сохранятся.

```bash
(
  file=$(mktemp) || exit 1
  trap 'rm -f "$file"' EXIT
  curl -fsSL https://raw.githubusercontent.com/Sam4015/KeenPanel/main/scripts/update.sh -o "$file" &&
  sudo bash "$file"
)
```

## Удалить KeenPanel

Команда [удалит панель и её VPN-хаб](docs/GUIDE.md#удаление-с-резервной-копией) после подтверждения домена. Для проверки без удаления добавьте `--check`.

```bash
sudo bash /opt/keenetic-webpanel/scripts/uninstall.sh
```
